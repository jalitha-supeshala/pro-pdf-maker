{
  "name": "pdf-maker-backend",
  "version": "1.0.0",
  "main": "api/index.js",
  "dependencies": {
    "cors": "^2.8.5",
    "crypto": "^1.0.1",
    "express": "^4.18.2",
    "firebase-admin": "^11.11.0",
    "md5": "^2.3.0"
  }
}
const express = require('express');
const crypto = require('crypto');
const admin = require('firebase-admin');
const bodyParser = require('body-parser');
require('dotenv').config();

// Initialize Firebase Admin SDK
const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});

const db = admin.firestore();
const app = express();

// PayHere sends notifications as x-www-form-urlencoded
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.json());

const MERCHANT_ID = process.env.PAYHERE_MERCHANT_ID;
const MERCHANT_SECRET = process.env.PAYHERE_SECRET;

/**
 * Endpoint to generate hash for PayHere Checkout
 * Called by Frontend before redirecting to PayHere
 */
app.post('/api/payments/checkout-params', (req, res) => {
    const { order_id, amount, currency, user_id } = req.body;
    
    // Format amount to 2 decimal places
    const amountFormatted = parseFloat(amount).toLocaleString('en-us', { minimumFractionDigits: 2 }).replaceAll(',', '');
    
    // Generate MD5 Hash of the Merchant Secret
    const hashedSecret = crypto.createHash('md5').update(MERCHANT_SECRET).digest('hex').toUpperCase();
    
    // Generate PayHere Signature
    const hash = crypto.createHash('md5')
        .update(MERCHANT_ID + order_id + amountFormatted + currency + hashedSecret)
        .digest('hex')
        .toUpperCase();

    res.status(200).json({
        merchant_id: MERCHANT_ID,
        hash: hash,
        order_id: order_id,
        amount: amountFormatted,
        currency: currency,
        custom_1: user_id // Pass user_id to identify the user in webhook
    });
});

/**
 * Webhook Endpoint (Notify URL)
 * PayHere sends a POST request here after payment completion
 */
app.post('/api/payments/notify', async (req, res) => {
    const {
        merchant_id,
        order_id,
        payhere_amount,
        payhere_currency,
        status_code,
        md5sig,
        custom_1: userId
    } = req.body;

    // 1. Verify the signature to ensure request authenticity
    const hashedSecret = crypto.createHash('md5').update(MERCHANT_SECRET).digest('hex').toUpperCase();
    
    const localMd5sig = crypto.createHash('md5')
        .update(merchant_id + order_id + payhere_amount + payhere_currency + status_code + hashedSecret)
        .digest('hex')
        .toUpperCase();

    if (localMd5sig === md5sig) {
        // 2. Check if payment was successful (status_code 2 = Success)
        if (status_code === '2') {
            try {
                // 3. Update Firestore User Entitlement
                const userRef = db.collection('users').doc(userId);
                await userRef.set({
                    subscription: {
                        status: 'active',
                        plan: 'premium',
                        last_payment_id: order_id,
                        updated_at: admin.firestore.FieldValue.serverTimestamp()
                    }
                }, { merge: true });
                
                console.log(`[Success] Entitlement updated for User: ${userId}`);
                return res.status(200).send('Webhook Processed');
            } catch (err) {
                console.error('[Error] Firestore update failed:', err);
                return res.status(500).send('Internal Server Error');
            }
        } else {
            console.warn(`[Info] Payment status not successful: ${status_code}`);
            return res.status(200).send('Payment Failed or Pending');
        }
    } else {
        console.error('[Security Warning] Invalid signature detected.');
        return res.status(401).send('Unauthorized Signature');
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Payment Backend listening on port ${PORT}`);
});
