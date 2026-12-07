package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	file := filepath.Join(t.TempDir(), "shop.json")
	store, err := NewStore(file)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store
}

func doRequest(t *testing.T, mux *http.ServeMux, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("X-Auth-Token", token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

type authResponse struct {
	User  publicUser `json:"user"`
	Token string     `json:"token"`
}

func register(t *testing.T, mux *http.ServeMux, name, email, password, role string) string {
	t.Helper()
	body := `{"name":"` + name + `","email":"` + email + `","password":"` + password + `","role":"` + role + `"}`
	rec := doRequest(t, mux, http.MethodPost, "/register", body, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("register %s status = %d, body = %s", email, rec.Code, rec.Body.String())
	}
	var resp authResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	if resp.Token == "" || resp.User.Role != role {
		t.Fatalf("register response = %+v, want a token and role %s", resp, role)
	}
	return resp.Token
}

func TestHealth(t *testing.T) {
	mux := buildMux(newTestStore(t))
	rec := doRequest(t, mux, http.MethodGet, "/health", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", rec.Code)
	}
}

func TestRegisterAndLogin(t *testing.T) {
	store := newTestStore(t)
	mux := buildMux(store)
	// Bad role, short password and a bad email are all refused.
	for _, body := range []string{
		`{"name":"A","email":"a@example.com","password":"secret1","role":"admin"}`,
		`{"name":"A","email":"a@example.com","password":"short","role":"buyer"}`,
		`{"name":"A","email":"notanemail","password":"secret1","role":"buyer"}`,
	} {
		rec := doRequest(t, mux, http.MethodPost, "/register", body, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("register %s status = %d, want 400", body, rec.Code)
		}
	}
	token := register(t, mux, "Hanna", "hanna@example.com", "secret123", "buyer")
	// The same email cannot register twice.
	rec := doRequest(t, mux, http.MethodPost, "/register", `{"name":"Hanna","email":"hanna@example.com","password":"secret123","role":"buyer"}`, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate register status = %d, want 400", rec.Code)
	}
	// Login works with the right password and fails with the wrong one.
	rec = doRequest(t, mux, http.MethodPost, "/login", `{"email":"hanna@example.com","password":"secret123"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200", rec.Code)
	}
	var loginResp authResponse
	if err := json.NewDecoder(rec.Body).Decode(&loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if loginResp.Token == "" {
		t.Fatalf("login returned no token")
	}
	token = loginResp.Token // login gives a fresh token; the old one is no longer valid.
	rec = doRequest(t, mux, http.MethodPost, "/login", `{"email":"hanna@example.com","password":"wrongpass"}`, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", rec.Code)
	}
	// /me works with the token and fails without it.
	rec = doRequest(t, mux, http.MethodGet, "/me", "", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("me status = %d, want 200", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodGet, "/me", "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me without token status = %d, want 401", rec.Code)
	}
	// The password hash is stored, never the plain password.
	if len(store.data.Users) != 1 || strings.Contains(store.data.Users[0].PasswordHash, "secret123") {
		t.Fatalf("password stored in plain text")
	}
}

func TestListSeedProductsAndCategories(t *testing.T) {
	mux := buildMux(newTestStore(t))
	rec := doRequest(t, mux, http.MethodGet, "/products", "", "")
	var products []Product
	if err := json.NewDecoder(rec.Body).Decode(&products); err != nil {
		t.Fatalf("decode products: %v", err)
	}
	if len(products) != 5 {
		t.Fatalf("got %d products, want 5 seeds", len(products))
	}
	rec = doRequest(t, mux, http.MethodGet, "/categories", "", "")
	var cats []Category
	if err := json.NewDecoder(rec.Body).Decode(&cats); err != nil {
		t.Fatalf("decode categories: %v", err)
	}
	if len(cats) != 4 {
		t.Fatalf("got %d categories, want 4", len(cats))
	}
	for _, c := range cats {
		if c.Name == "food" && c.Count != 2 {
			t.Fatalf("food category count = %d, want 2", c.Count)
		}
	}
}

func TestGetProductAnd404(t *testing.T) {
	mux := buildMux(newTestStore(t))
	rec := doRequest(t, mux, http.MethodGet, "/products/1", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status = %d, want 200", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodGet, "/products/999", "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing product status = %d, want 404", rec.Code)
	}
}

func TestSellerCanAddBuyerCannot(t *testing.T) {
	mux := buildMux(newTestStore(t))
	seller := register(t, mux, "Amina", "amina@example.com", "secret123", "seller")
	buyer := register(t, mux, "Hanna", "hanna@example.com", "secret123", "buyer")
	// No token at all: refused.
	rec := doRequest(t, mux, http.MethodPost, "/products", `{"name":"Tea","category":"food","price":120,"stock":5}`, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token status = %d, want 401", rec.Code)
	}
	// A buyer cannot add a product.
	rec = doRequest(t, mux, http.MethodPost, "/products", `{"name":"Tea","category":"food","price":120,"stock":5}`, buyer)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("buyer add status = %d, want 403", rec.Code)
	}
	// A seller can, and the product belongs to her.
	rec = doRequest(t, mux, http.MethodPost, "/products", `{"name":"Green Tea","category":"food","price":120,"stock":5}`, seller)
	if rec.Code != http.StatusCreated {
		t.Fatalf("seller add status = %d, want 201", rec.Code)
	}
	var p Product
	if err := json.NewDecoder(rec.Body).Decode(&p); err != nil {
		t.Fatalf("decode product: %v", err)
	}
	if p.ID != "6" || p.SellerName != "Amina" {
		t.Fatalf("new product = %+v, want id 6 owned by Amina", p)
	}
	// The food category now has 3 products.
	rec = doRequest(t, mux, http.MethodGet, "/products?category=food", "", "")
	var products []Product
	_ = json.NewDecoder(rec.Body).Decode(&products)
	if len(products) != 3 {
		t.Fatalf("food products = %d, want 3", len(products))
	}
}

func TestSellerCanOnlyChangeOwnProducts(t *testing.T) {
	mux := buildMux(newTestStore(t))
	seller1 := register(t, mux, "Amina", "amina@example.com", "secret123", "seller")
	seller2 := register(t, mux, "Beti", "beti@example.com", "secret123", "seller")
	rec := doRequest(t, mux, http.MethodPost, "/products", `{"name":"Tea","category":"food","price":120,"stock":5}`, seller1)
	var p Product
	_ = json.NewDecoder(rec.Body).Decode(&p)
	// The other seller cannot change or delete it.
	rec = doRequest(t, mux, http.MethodPut, "/products/"+p.ID, `{"name":"Tea","category":"food","price":130,"stock":5}`, seller2)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other seller update status = %d, want 403", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodDelete, "/products/"+p.ID, "", seller2)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other seller delete status = %d, want 403", rec.Code)
	}
	// The owner can change it, and validation still applies.
	rec = doRequest(t, mux, http.MethodPut, "/products/"+p.ID, `{"name":"","category":"food","price":130,"stock":5}`, seller1)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty name update status = %d, want 400", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodPut, "/products/"+p.ID, `{"name":"Tea","category":"food","price":130,"stock":5}`, seller1)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner update status = %d, want 200", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodDelete, "/products/"+p.ID, "", seller1)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("owner delete status = %d, want 204", rec.Code)
	}
}

func TestSearchProducts(t *testing.T) {
	mux := buildMux(newTestStore(t))
	rec := doRequest(t, mux, http.MethodGet, "/products?q=coffee", "", "")
	var products []Product
	_ = json.NewDecoder(rec.Body).Decode(&products)
	if len(products) != 2 {
		t.Fatalf("search coffee got %d products, want 2", len(products))
	}
	rec = doRequest(t, mux, http.MethodGet, "/products?category=food", "", "")
	_ = json.NewDecoder(rec.Body).Decode(&products)
	if len(products) != 2 {
		t.Fatalf("category food got %d products, want 2", len(products))
	}
}

func TestCartNeedsLoginAndStockCheck(t *testing.T) {
	mux := buildMux(newTestStore(t))
	buyer := register(t, mux, "Hanna", "hanna@example.com", "secret123", "buyer")
	rec := doRequest(t, mux, http.MethodGet, "/cart", "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cart without login status = %d, want 401", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"1","quantity":2}`, buyer)
	if rec.Code != http.StatusOK {
		t.Fatalf("add to cart status = %d, want 200", rec.Code)
	}
	var cart Cart
	if err := json.NewDecoder(rec.Body).Decode(&cart); err != nil {
		t.Fatalf("decode cart: %v", err)
	}
	if cart.Total != 900 || cart.Count != 2 {
		t.Fatalf("cart total = %v count = %d, want 900 and 2", cart.Total, cart.Count)
	}
	// Product 5 has only 10 in stock.
	rec = doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"5","quantity":11}`, buyer)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over stock status = %d, want 400", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"999","quantity":1}`, buyer)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing product status = %d, want 404", rec.Code)
	}
	// Carts are per user: a second buyer starts empty.
	buyer2 := register(t, mux, "Sara", "sara@example.com", "secret123", "buyer")
	rec = doRequest(t, mux, http.MethodGet, "/cart", "", buyer2)
	_ = json.NewDecoder(rec.Body).Decode(&cart)
	if cart.Count != 0 {
		t.Fatalf("second buyer cart count = %d, want 0", cart.Count)
	}
	// Remove one, then remove the rest.
	rec = doRequest(t, mux, http.MethodPost, "/cart/remove", `{"product_id":"1","quantity":1}`, buyer)
	_ = json.NewDecoder(rec.Body).Decode(&cart)
	if cart.Count != 1 {
		t.Fatalf("cart count after remove = %d, want 1", cart.Count)
	}
	rec = doRequest(t, mux, http.MethodPost, "/cart/remove", `{"product_id":"1","quantity":1}`, buyer)
	_ = json.NewDecoder(rec.Body).Decode(&cart)
	if cart.Count != 0 {
		t.Fatalf("cart count after full remove = %d, want 0", cart.Count)
	}
}

func TestCheckoutAndOrderVisibility(t *testing.T) {
	store := newTestStore(t)
	mux := buildMux(store)
	buyer := register(t, mux, "Hanna", "hanna@example.com", "secret123", "buyer")
	seller := register(t, mux, "Amina", "amina@example.com", "secret123", "seller")
	// Empty cart cannot be checked out.
	rec := doRequest(t, mux, http.MethodPost, "/checkout", `{"customer_name":"Hanna"}`, buyer)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty checkout status = %d, want 400", rec.Code)
	}
	doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"1","quantity":2}`, buyer)
	doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"3","quantity":1}`, buyer)
	rec = doRequest(t, mux, http.MethodPost, "/checkout", `{}`, buyer)
	if rec.Code != http.StatusCreated {
		t.Fatalf("checkout status = %d, want 201", rec.Code)
	}
	var order Order
	if err := json.NewDecoder(rec.Body).Decode(&order); err != nil {
		t.Fatalf("decode order: %v", err)
	}
	if order.Total != 1180 || len(order.Items) != 2 || order.Status != "placed" || order.CustomerName != "Hanna" {
		t.Fatalf("order = %+v, want total 1180, 2 items, placed, Hanna", order)
	}
	p, _ := store.Product("1")
	if p.Stock != 18 {
		t.Fatalf("coffee stock = %d, want 18", p.Stock)
	}
	if cart := store.Cart("1"); cart.Count != 0 {
		// buyer id is 1; her cart must be empty after checkout.
		t.Fatalf("cart count after checkout = %d, want 0", cart.Count)
	}
	// The buyer sees her order, another buyer does not.
	buyer2 := register(t, mux, "Sara", "sara@example.com", "secret123", "buyer")
	rec = doRequest(t, mux, http.MethodGet, "/orders", "", buyer)
	var orders []Order
	_ = json.NewDecoder(rec.Body).Decode(&orders)
	if len(orders) != 1 {
		t.Fatalf("buyer orders = %d, want 1", len(orders))
	}
	rec = doRequest(t, mux, http.MethodGet, "/orders", "", buyer2)
	_ = json.NewDecoder(rec.Body).Decode(&orders)
	if len(orders) != 0 {
		t.Fatalf("other buyer orders = %d, want 0", len(orders))
	}
	rec = doRequest(t, mux, http.MethodGet, "/orders/1", "", buyer2)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other buyer get order status = %d, want 404", rec.Code)
	}
	// The shop seller does not own these products, so she sees no orders.
	// A seller who does own a product in an order sees it.
	rec = doRequest(t, mux, http.MethodGet, "/orders", "", seller)
	_ = json.NewDecoder(rec.Body).Decode(&orders)
	if len(orders) != 0 {
		t.Fatalf("unrelated seller orders = %d, want 0", len(orders))
	}
}

func TestSellerSeesOwnOrders(t *testing.T) {
	mux := buildMux(newTestStore(t))
	seller := register(t, mux, "Amina", "amina@example.com", "secret123", "seller")
	buyer := register(t, mux, "Hanna", "hanna@example.com", "secret123", "buyer")
	rec := doRequest(t, mux, http.MethodPost, "/products", `{"name":"Tea","category":"food","price":120,"stock":5}`, seller)
	var p Product
	_ = json.NewDecoder(rec.Body).Decode(&p)
	doRequest(t, mux, http.MethodPost, "/cart/add", `{"product_id":"`+p.ID+`","quantity":1}`, buyer)
	rec = doRequest(t, mux, http.MethodPost, "/checkout", `{}`, buyer)
	if rec.Code != http.StatusCreated {
		t.Fatalf("checkout status = %d, want 201", rec.Code)
	}
	rec = doRequest(t, mux, http.MethodGet, "/orders", "", seller)
	var orders []Order
	_ = json.NewDecoder(rec.Body).Decode(&orders)
	if len(orders) != 1 {
		t.Fatalf("seller orders = %d, want 1", len(orders))
	}
	rec = doRequest(t, mux, http.MethodGet, "/orders/1", "", seller)
	if rec.Code != http.StatusOK {
		t.Fatalf("seller get order status = %d, want 200", rec.Code)
	}
}

func TestBadJSON(t *testing.T) {
	mux := buildMux(newTestStore(t))
	rec := doRequest(t, mux, http.MethodPost, "/products", `{bad json`, register(t, mux, "Amina", "amina@example.com", "secret123", "seller"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json status = %d, want 400", rec.Code)
	}
}

func TestPersistenceOnReload(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "shop.json")
	store, err := NewStore(file)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	seller, _, err := store.Register("Amina", "amina@example.com", "secret123", "seller")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := store.CreateProduct(seller, Product{Name: "Test Product", Category: "food", Price: 99, Stock: 3}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("shop.json was not written: %v", err)
	}
	reloaded, err := NewStore(file)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if p, ok := reloaded.Product("6"); !ok || p.Name != "Test Product" {
		t.Fatalf("reloaded product = %+v, ok = %v, want Test Product", p, ok)
	}
	if _, ok := reloaded.UserByToken(seller.Token); !ok {
		t.Fatalf("reloaded user token not found")
	}
}
