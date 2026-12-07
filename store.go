package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var errNotFound = errors.New("not found")
var errForbidden = errors.New("you can only change your own products")

type User struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Email        string `json:"email"`
	Role         string `json:"role"`          // "buyer" or "seller"
	PasswordHash string `json:"password_hash"` // salt$hash, never sent out (handlers only return Public())
	Token        string `json:"token"`         // only used to look a user up, never sent except at login/register
}

type publicUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

func (u User) Public() publicUser {
	return publicUser{ID: u.ID, Name: u.Name, Email: u.Email, Role: u.Role}
}

type Product struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Category    string  `json:"category"`
	Price       float64 `json:"price"`
	Stock       int     `json:"stock"`
	SellerID    string  `json:"seller_id"`
	SellerName  string  `json:"seller_name"`
}

type CartItem struct {
	ProductID string  `json:"product_id"`
	Name      string  `json:"name"`
	Price     float64 `json:"price"`
	Quantity  int     `json:"quantity"`
}

type Cart struct {
	Items []CartItem `json:"items"`
	Total float64    `json:"total"`
	Count int        `json:"count"`
}

type OrderItem struct {
	ProductID string  `json:"product_id"`
	Name      string  `json:"name"`
	Price     float64 `json:"price"`
	Quantity  int     `json:"quantity"`
	SellerID  string  `json:"seller_id"`
}

type Order struct {
	ID           string      `json:"id"`
	CustomerID   string      `json:"customer_id"`
	CustomerName string      `json:"customer_name"`
	Items        []OrderItem `json:"items"`
	Total        float64     `json:"total"`
	Status       string      `json:"status"`
	CreatedAt    time.Time   `json:"created_at"`
}

type Category struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type shopData struct {
	Products    []Product                 `json:"products"`
	Users       []User                    `json:"users"`
	Carts       map[string]map[string]int `json:"carts"`
	Orders      []Order                   `json:"orders"`
	NextProduct int                       `json:"next_product"`
	NextOrder   int                       `json:"next_order"`
	NextUser    int                       `json:"next_user"`
}

type Store struct {
	mu   sync.Mutex
	file string
	data shopData
}

func NewStore(file string) (*Store, error) {
	s := &Store{file: file}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func ensureDir(file string) {
	dir := filepath.Dir(file)
	if dir != "." && dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
}

func (s *Store) load() error {
	raw, err := os.ReadFile(s.file)
	if err != nil {
		if os.IsNotExist(err) {
			s.data = seedData()
			return s.saveLocked()
		}
		return err
	}
	if len(raw) == 0 {
		s.data = seedData()
		return s.saveLocked()
	}
	if err := json.Unmarshal(raw, &s.data); err != nil {
		return err
	}
	if s.data.Carts == nil {
		s.data.Carts = map[string]map[string]int{}
	}
	if s.data.Products == nil {
		s.data.Products = []Product{}
	}
	if s.data.Orders == nil {
		s.data.Orders = []Order{}
	}
	if s.data.Users == nil {
		s.data.Users = []User{}
	}
	return nil
}

func seedData() shopData {
	return shopData{
		Products: []Product{
			{ID: "1", Name: "Ethiopian Coffee Beans 1kg", Description: "Freshly roasted Yirgacheffe coffee beans.", Category: "coffee", Price: 450, Stock: 20, SellerID: "shop", SellerName: "Ej-Bej Shop"},
			{ID: "2", Name: "Handwoven Cotton Scarf", Description: "A soft scarf woven by hand in Ethiopia.", Category: "clothing", Price: 350, Stock: 15, SellerID: "shop", SellerName: "Ej-Bej Shop"},
			{ID: "3", Name: "Pure Honey Jar 500g", Description: "Natural honey from highland bees.", Category: "food", Price: 280, Stock: 30, SellerID: "shop", SellerName: "Ej-Bej Shop"},
			{ID: "4", Name: "Teff Flour 5kg", Description: "White teff flour, good for injera.", Category: "food", Price: 400, Stock: 25, SellerID: "shop", SellerName: "Ej-Bej Shop"},
			{ID: "5", Name: "Clay Coffee Pot (Jebena)", Description: "A traditional clay pot for brewing coffee.", Category: "home", Price: 250, Stock: 10, SellerID: "shop", SellerName: "Ej-Bej Shop"},
		},
		Users:       []User{},
		Carts:       map[string]map[string]int{},
		Orders:      []Order{},
		NextProduct: 6,
		NextOrder:   1,
		NextUser:    1,
	}
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.file)
}

// Passwords and tokens. Passwords are never stored in plain text:
// each one is saved as salt$hash, with a random salt per user.

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(hex.EncodeToString(salt) + password))
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(sum[:]), nil
}

func checkPassword(stored, password string) bool {
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + password))
	return hex.EncodeToString(sum[:]) == parts[1]
}

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Users

func (s *Store) Register(name, email, password, role string) (User, string, error) {
	name = strings.TrimSpace(name)
	email = strings.ToLower(strings.TrimSpace(email))
	role = strings.ToLower(strings.TrimSpace(role))
	if name == "" {
		return User{}, "", errors.New("name is required")
	}
	if email == "" || !strings.Contains(email, "@") {
		return User{}, "", errors.New("a valid email is required")
	}
	if len(password) < 6 {
		return User{}, "", errors.New("password must be at least 6 characters")
	}
	if role != "buyer" && role != "seller" {
		return User{}, "", errors.New("role must be buyer or seller")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.Email == email {
			return User{}, "", errors.New("that email is already registered")
		}
	}
	hash, err := hashPassword(password)
	if err != nil {
		return User{}, "", err
	}
	token, err := newToken()
	if err != nil {
		return User{}, "", err
	}
	user := User{
		ID:           fmt.Sprintf("%d", s.data.NextUser),
		Name:         name,
		Email:        email,
		Role:         role,
		PasswordHash: hash,
		Token:        token,
	}
	s.data.NextUser++
	s.data.Users = append(s.data.Users, user)
	if err := s.saveLocked(); err != nil {
		return User{}, "", err
	}
	return user, token, nil
}

func (s *Store) Login(email, password string) (User, string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Users {
		if s.data.Users[i].Email == email {
			if !checkPassword(s.data.Users[i].PasswordHash, password) {
				return User{}, "", errors.New("wrong email or password")
			}
			token, err := newToken()
			if err != nil {
				return User{}, "", err
			}
			s.data.Users[i].Token = token
			if err := s.saveLocked(); err != nil {
				return User{}, "", err
			}
			return s.data.Users[i], token, nil
		}
	}
	return User{}, "", errors.New("wrong email or password")
}

func (s *Store) UserByToken(token string) (User, bool) {
	if token == "" {
		return User{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.Token == token {
			return u, true
		}
	}
	return User{}, false
}

// Categories

func (s *Store) Categories() []Category {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]int{}
	for _, p := range s.data.Products {
		counts[p.Category]++
	}
	out := []Category{}
	for name, count := range counts {
		out = append(out, Category{Name: name, Count: count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Products

func (s *Store) Products(q, category string) []Product {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Product{}
	q = strings.ToLower(strings.TrimSpace(q))
	category = strings.ToLower(strings.TrimSpace(category))
	for _, p := range s.data.Products {
		if category != "" && strings.ToLower(p.Category) != category {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(p.Name), q) && !strings.Contains(strings.ToLower(p.Description), q) {
			continue
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Store) Product(id string) (Product, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.data.Products {
		if p.ID == id {
			return p, true
		}
	}
	return Product{}, false
}

func validateProduct(p Product) error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("name is required")
	}
	if strings.TrimSpace(p.Category) == "" {
		return errors.New("category is required")
	}
	if p.Price <= 0 {
		return errors.New("price must be more than zero")
	}
	if p.Stock < 0 {
		return errors.New("stock cannot be negative")
	}
	return nil
}

func (s *Store) CreateProduct(seller User, p Product) (Product, error) {
	if err := validateProduct(p); err != nil {
		return Product{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p.ID = fmt.Sprintf("%d", s.data.NextProduct)
	s.data.NextProduct++
	p.Name = strings.TrimSpace(p.Name)
	p.Category = strings.TrimSpace(p.Category)
	p.Description = strings.TrimSpace(p.Description)
	p.SellerID = seller.ID
	p.SellerName = seller.Name
	s.data.Products = append(s.data.Products, p)
	if err := s.saveLocked(); err != nil {
		return Product{}, err
	}
	return p, nil
}

func (s *Store) UpdateProduct(seller User, id string, p Product) (Product, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Products {
		if s.data.Products[i].ID == id {
			if s.data.Products[i].SellerID != seller.ID {
				return Product{}, errForbidden
			}
			if err := validateProduct(p); err != nil {
				return Product{}, err
			}
			p.ID = id
			p.Name = strings.TrimSpace(p.Name)
			p.Category = strings.TrimSpace(p.Category)
			p.Description = strings.TrimSpace(p.Description)
			p.SellerID = s.data.Products[i].SellerID
			p.SellerName = s.data.Products[i].SellerName
			s.data.Products[i] = p
			if err := s.saveLocked(); err != nil {
				return Product{}, err
			}
			return p, nil
		}
	}
	return Product{}, errNotFound
}

func (s *Store) DeleteProduct(seller User, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Products {
		if s.data.Products[i].ID == id {
			if s.data.Products[i].SellerID != seller.ID {
				return errForbidden
			}
			s.data.Products = append(s.data.Products[:i], s.data.Products[i+1:]...)
			for _, cart := range s.data.Carts {
				delete(cart, id)
			}
			return s.saveLocked()
		}
	}
	return errNotFound
}

// Cart — one cart per logged-in user.

func (s *Store) Cart(userID string) Cart {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cartLocked(userID)
}

func (s *Store) cartLocked(userID string) Cart {
	cart := Cart{Items: []CartItem{}}
	items := s.data.Carts[userID]
	for _, p := range s.data.Products {
		qty, ok := items[p.ID]
		if !ok || qty <= 0 {
			continue
		}
		cart.Items = append(cart.Items, CartItem{ProductID: p.ID, Name: p.Name, Price: p.Price, Quantity: qty})
		cart.Total += p.Price * float64(qty)
		cart.Count += qty
	}
	return cart
}

func (s *Store) AddToCart(userID, productID string, quantity int) (Cart, error) {
	if quantity <= 0 {
		return Cart{}, errors.New("quantity must be more than zero")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var product *Product
	for i := range s.data.Products {
		if s.data.Products[i].ID == productID {
			product = &s.data.Products[i]
			break
		}
	}
	if product == nil {
		return Cart{}, errNotFound
	}
	cart := s.data.Carts[userID]
	if cart == nil {
		cart = map[string]int{}
		s.data.Carts[userID] = cart
	}
	if cart[productID]+quantity > product.Stock {
		return Cart{}, fmt.Errorf("only %d in stock", product.Stock)
	}
	cart[productID] += quantity
	if err := s.saveLocked(); err != nil {
		return Cart{}, err
	}
	return s.cartLocked(userID), nil
}

func (s *Store) RemoveFromCart(userID, productID string, quantity int) (Cart, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cart := s.data.Carts[userID]
	qty, ok := cart[productID]
	if !ok || qty <= 0 {
		return Cart{}, errNotFound
	}
	if quantity <= 0 || quantity >= qty {
		delete(cart, productID)
	} else {
		cart[productID] = qty - quantity
	}
	if err := s.saveLocked(); err != nil {
		return Cart{}, err
	}
	return s.cartLocked(userID), nil
}

// Orders

// OrdersFor returns the orders a user is allowed to see: buyers see
// their own orders, sellers see orders that contain their products.
func (s *Store) OrdersFor(user User) []Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Order{}
	for _, o := range s.data.Orders {
		if user.Role == "buyer" && o.CustomerID == user.ID {
			out = append(out, o)
			continue
		}
		if user.Role == "seller" {
			for _, item := range o.Items {
				if item.SellerID == user.ID {
					out = append(out, o)
					break
				}
			}
		}
	}
	return out
}

func (s *Store) OrderFor(user User, id string) (Order, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.data.Orders {
		if o.ID != id {
			continue
		}
		if user.Role == "buyer" && o.CustomerID == user.ID {
			return o, true
		}
		if user.Role == "seller" {
			for _, item := range o.Items {
				if item.SellerID == user.ID {
					return o, true
				}
			}
		}
	}
	return Order{}, false
}

func (s *Store) Checkout(user User, customerName string) (Order, error) {
	if strings.TrimSpace(customerName) == "" {
		customerName = user.Name
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cart := s.cartLocked(user.ID)
	if len(cart.Items) == 0 {
		return Order{}, errors.New("cart is empty")
	}
	for _, item := range cart.Items {
		for i := range s.data.Products {
			if s.data.Products[i].ID == item.ProductID {
				if item.Quantity > s.data.Products[i].Stock {
					return Order{}, fmt.Errorf("only %d of %s in stock", s.data.Products[i].Stock, s.data.Products[i].Name)
				}
			}
		}
	}
	order := Order{
		ID:           fmt.Sprintf("%d", s.data.NextOrder),
		CustomerID:   user.ID,
		CustomerName: strings.TrimSpace(customerName),
		Items:        []OrderItem{},
		Total:        cart.Total,
		Status:       "placed",
		CreatedAt:    time.Now().UTC(),
	}
	s.data.NextOrder++
	for _, item := range cart.Items {
		var sellerID string
		for i := range s.data.Products {
			if s.data.Products[i].ID == item.ProductID {
				sellerID = s.data.Products[i].SellerID
				s.data.Products[i].Stock -= item.Quantity
			}
		}
		order.Items = append(order.Items, OrderItem{ProductID: item.ProductID, Name: item.Name, Price: item.Price, Quantity: item.Quantity, SellerID: sellerID})
	}
	s.data.Orders = append(s.data.Orders, order)
	s.data.Carts[user.ID] = map[string]int{}
	if err := s.saveLocked(); err != nil {
		return Order{}, err
	}
	return order, nil
}
