# Ej-Bej-online-store

I made a small online store in Go, because I wanted to learn how a real shop works. There are two kinds of people in it: buyers and sellers. You make an account and choose which one you are, then you log in. Your password is not saved as it is, it is saved as a scrambled hash, so nobody can read it from the file.

As a buyer, you can look at the products, browse them by category, search by name, put things in your cart, and check out. When you check out, it makes an order and takes the items out of stock, so you cannot sell more than you have. You can also see your own orders.

As a seller, you can add your own products, change them, and delete them. You cannot change another seller's products. You can also see the orders that have your products in them.

Everything is saved in a file, so it is still there when you restart it. There is no database to set up. It starts with a few products already in it, so you can try it right away.

To run it, you need Go, then type go run . in your terminal. The server runs on port 9023, and you can see the products at localhost:9023/products.

I wrote tests for it too, and they all pass. You can run them with go test ./...
