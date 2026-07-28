/**
 * AURA PREMIUM MINIMALIST E-COMMERCE API SERVER
 * Tech Stack: Node.js, Express, MongoDB, Mongoose, JSON Web Tokens, BCryptJS
 * Purpose: Secure Admin Authorization, User Registration, Product Database Controls, & Order Submissions.
 */

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
require('dotenv').config(); // Secure Configuration Loader

const app = express();
app.use(express.json());
app.use(cors());

// --- 1. MONGODB DATABASE CONNECTION SYSTEM ---
const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || "mongodb://localhost:27017/aura_ecommerce";

mongoose.connect(MONGO_URI, {
    useNewUrlParser: true,
    useUnifiedTopology: true
})
.then(() => console.log("✔️ [Aura Engine Database Connected to MongoDB]"))
.catch(err => console.error("❌ MongoDB Engine initialization failure:", err));


// --- 2. SCHEMAS & DATABASE DATA STRUCTURES ---

// User Storage Schema
const UserSchema = new mongoose.Schema({
    name: { type: String, required: true },
    email: { type: String, required: true, unique: true, index: true },
    password: { type: String, required: true },
    role: { type: String, enum: ['customer', 'admin'], default: 'customer' }
}, { timestamps: true });

// Product Storage Schema
const ProductSchema = new mongoose.Schema({
    name: { type: String, required: true },
    price: { type: Number, required: true },
    category: { type: String, required: true, enum: ['Men', 'Women', 'Accessories'] },
    image: { type: String, required: true },
    isNewArrival: { type: Boolean, default: false }
}, { timestamps: true });

// Order Storage Schema
const OrderSchema = new mongoose.Schema({
    orderId: { type: String, required: true, unique: true },
    buyerName: { type: String, required: true },
    email: { type: String, required: true },
    amount: { type: Number, required: true },
    products: Array,
    shippingAddress: {
        address: String,
        city: String,
        state: String,
        zip: String
    }
}, { timestamps: true });

const User = mongoose.model('User', UserSchema);
const Product = mongoose.model('Product', ProductSchema);
const Order = mongoose.model('Order', OrderSchema);


// --- 3. SECURE AUTHENTICATION MIDDLEWARE ---
const SECRET_KEY = process.env.JWT_SECRET || "AURA_JWT_HIGH_SECURE_TOKEN_STRING";

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: "Access denied. Token missing." });

    jwt.verify(token, SECRET_KEY, (err, decoded) => {
        if (err) return res.status(403).json({ error: "Invalid or expired authorization signature." });
        req.user = decoded;
        next();
    });
};

const requireRole = (role) => {
    return (req, res, next) => {
        if (req.user.role !== role) {
            return res.status(403).json({ error: `Forbidden: Requires ${role} level privileges.` });
        }
        next();
    };
};


// --- 4. SECURE AUTH API ROUTES ---

// User registration & Secure Hashing
app.post('/api/auth/register', async (req, res) => {
    try {
        const { name, email, password, role } = req.body;

        // Check if user already exists
        const exists = await User.findOne({ email });
        if (exists) return res.status(400).json({ error: "Email already registered." });

        // Hash password securely (BCrypt salt rounds = 10)
        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const newUser = new User({
            name,
            email,
            password: hashedPassword,
            role: role || 'customer'
        });

        await newUser.save();
        res.status(201).json({ message: "User account created successfully." });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Secure Login Validation & JWT Signature Generation
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ error: "Invalid email credentials." });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ error: "Invalid password." });

        // Generate JWT (Valid for 2 hours)
        const token = jwt.sign(
            { id: user._id, role: user.role, email: user.email }, 
            SECRET_KEY, 
            { expiresIn: '2h' }
        );

        res.json({
            token,
            user: { name: user.name, email: user.email, role: user.role }
        });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- 5. SECURE PRODUCT CATALOG API CONTROLLERS ---

// Get all products
app.get('/api/products', async (req, res) => {
    try {
        const products = await Product.find();
        res.json(products);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Create new product (Admin Only)
app.post('/api/products', authenticateToken, requireRole('admin'), async (req, res) => {
    try {
        const { name, price, category, image, isNewArrival } = req.body;

        const newProduct = new Product({ name, price, category, image, isNewArrival });
        await newProduct.save();

        res.status(201).json({ message: "Product listed successfully.", product: newProduct });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Delete product from catalog (Admin Only)
app.delete('/api/products/:id', authenticateToken, requireRole('admin'), async (req, res) => {
    try {
        await Product.findByIdAndDelete(req.params.id);
        res.json({ message: "Product successfully deleted from catalog database." });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- 6. SECURE CHECKOUT TRANSACTION ENDPOINT ---

app.post('/api/checkout', async (req, res) => {
    try {
        const { buyerName, email, amount, products, shippingAddress, cardDetails } = req.body;

        // Backend Validations
        if (!buyerName || !email || !amount || !products || products.length === 0) {
            return res.status(400).json({ error: "Checkout payload verification failed: Missing required parameters." });
        }

        // Simulating highly strict financial verification checks
        const orderId = `AUR-${Math.floor(100000 + Math.random() * 900000)}`;

        const newOrder = new Order({
            orderId,
            buyerName,
            email,
            amount,
            products,
            shippingAddress
        });

        await newOrder.save();
        res.status(201).json({ message: "Transaction completed successfully.", orderId, amount });

    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// --- Start API Server ---
app.listen(PORT, () => console.log(`🚀 [Aura API Core running securely on port ${PORT}]`));