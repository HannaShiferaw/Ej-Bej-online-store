package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "9023"
	}
	dataFile := os.Getenv("SHOP_FILE")
	if dataFile == "" {
		dataFile = "shop.json"
	}
	ensureDir(dataFile)

	store, err := NewStore(dataFile)
	if err != nil {
		log.Fatalf("cannot open shop: %v", err)
	}

	server := &http.Server{
		Addr:         ":" + port,
		Handler:      buildMux(store),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	log.Printf("ej-bej-online-store listening on port %s", port)
	log.Fatal(server.ListenAndServe())
}

// authUser reads the token from the X-Auth-Token header or a Bearer
// token, and returns the logged-in user. No token means no user.
func authUser(store *Store, r *http.Request) (User, bool) {
	token := r.Header.Get("X-Auth-Token")
	if token == "" {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			token = strings.TrimPrefix(auth, "Bearer ")
		}
	}
	return store.UserByToken(token)
}

func requireLogin(store *Store, w http.ResponseWriter, r *http.Request) (User, bool) {
	user, ok := authUser(store, r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "please log in first")
		return User{}, false
	}
	return user, true
}

func buildMux(store *Store) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", healthHandler)

	// Login: register and log in. Passwords are hashed, never stored plain.
	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			Name     string `json:"name"`
			Email    string `json:"email"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		user, token, err := store.Register(body.Name, body.Email, body.Password, body.Role)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"user": user.Public(), "token": token})
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		user, token, err := store.Login(body.Email, body.Password)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": user.Public(), "token": token})
	})

	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, user.Public())
	})

	// Categories: every category in the shop, with how many products it has.
	mux.HandleFunc("/categories", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, store.Categories())
	})

	// Products: anyone can browse. Only sellers can add products.
	mux.HandleFunc("/products", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, store.Products(r.URL.Query().Get("q"), r.URL.Query().Get("category")))
		case http.MethodPost:
			user, ok := requireLogin(store, w, r)
			if !ok {
				return
			}
			if user.Role != "seller" {
				writeError(w, http.StatusForbidden, "only sellers can add products")
				return
			}
			var p Product
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				writeError(w, http.StatusBadRequest, "bad json")
				return
			}
			saved, err := store.CreateProduct(user, p)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, saved)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})

	mux.HandleFunc("/products/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/products/")
		if id == "" || strings.Contains(id, "/") {
			writeError(w, http.StatusNotFound, "product not found")
			return
		}
		switch r.Method {
		case http.MethodGet:
			p, ok := store.Product(id)
			if !ok {
				writeError(w, http.StatusNotFound, "product not found")
				return
			}
			writeJSON(w, http.StatusOK, p)
		case http.MethodPut:
			user, ok := requireLogin(store, w, r)
			if !ok {
				return
			}
			if user.Role != "seller" {
				writeError(w, http.StatusForbidden, "only sellers can change products")
				return
			}
			var p Product
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				writeError(w, http.StatusBadRequest, "bad json")
				return
			}
			updated, err := store.UpdateProduct(user, id, p)
			if err != nil {
				if errors.Is(err, errNotFound) {
					writeError(w, http.StatusNotFound, "product not found")
					return
				}
				if errors.Is(err, errForbidden) {
					writeError(w, http.StatusForbidden, err.Error())
					return
				}
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, updated)
		case http.MethodDelete:
			user, ok := requireLogin(store, w, r)
			if !ok {
				return
			}
			if user.Role != "seller" {
				writeError(w, http.StatusForbidden, "only sellers can delete products")
				return
			}
			if err := store.DeleteProduct(user, id); err != nil {
				if errors.Is(err, errNotFound) {
					writeError(w, http.StatusNotFound, "product not found")
					return
				}
				writeError(w, http.StatusForbidden, err.Error())
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})

	// Cart: your own cart, so you must be logged in.
	mux.HandleFunc("/cart", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, store.Cart(user.ID))
	})

	mux.HandleFunc("/cart/add", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			ProductID string `json:"product_id"`
			Quantity  int    `json:"quantity"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		cart, err := store.AddToCart(user.ID, body.ProductID, body.Quantity)
		if err != nil {
			if errors.Is(err, errNotFound) {
				writeError(w, http.StatusNotFound, "product not found")
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, cart)
	})

	mux.HandleFunc("/cart/remove", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			ProductID string `json:"product_id"`
			Quantity  int    `json:"quantity"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		cart, err := store.RemoveFromCart(user.ID, body.ProductID, body.Quantity)
		if err != nil {
			writeError(w, http.StatusNotFound, "product not found in cart")
			return
		}
		writeJSON(w, http.StatusOK, cart)
	})

	// Checkout: buyers check out their cart; sellers see orders with their products.
	mux.HandleFunc("/checkout", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var body struct {
			CustomerName string `json:"customer_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "bad json")
			return
		}
		order, err := store.Checkout(user, body.CustomerName)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, order)
	})

	mux.HandleFunc("/orders", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, store.OrdersFor(user))
	})

	mux.HandleFunc("/orders/", func(w http.ResponseWriter, r *http.Request) {
		user, ok := requireLogin(store, w, r)
		if !ok {
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/orders/")
		if id == "" || strings.Contains(id, "/") {
			writeError(w, http.StatusNotFound, "order not found")
			return
		}
		order, ok := store.OrderFor(user, id)
		if !ok {
			writeError(w, http.StatusNotFound, "order not found")
			return
		}
		writeJSON(w, http.StatusOK, order)
	})

	return mux
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
