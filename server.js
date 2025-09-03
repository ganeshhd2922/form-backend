require('dotenv').config();
const express = require('express');
const axios = require('axios');
const cors = require('cors');


const app = express();
app.use(cors());
app.use(express.json());


const PORT = process.env.PORT || 5000;


// In-memory OTP store. For production use Redis/DB with TTL.
const otpStore = new Map();


function generateOtp() {
return Math.floor(1000 + Math.random() * 9000).toString();
}
// Helper: send through authkey.io
async function sendOtpToPhone({ phone, name, otp }) {
// authkey.io expects a GET with those query params (per your example URL)
const url = 'https://api.authkey.io/request';
return axios.get(url, {
params: {
authkey: process.env.AUTHKEY,
mobile: phone,
country_code: process.env.COUNTRY_CODE || '91',
sid: process.env.SID,
name: name || 'Student',
otp: otp,
},
timeout: 10000,
});
}


// POST /send-otp
// body: { phone, name }
app.post('/send-otp', async (req, res) => {
try {
const { phone, name } = req.body;
if (!phone) return res.status(400).json({ success: false, message: 'Phone is required' });


// simple rate-limit per phone: don't re-send if less than 30s since last send
const existing = otpStore.get(phone);
if (existing && Date.now() - existing.sentAt < 30 * 1000) {
return res.status(429).json({ success: false, message: 'Please wait before requesting OTP again.' });
}


const otp = generateOtp();


// call authkey API
await sendOtpToPhone({ phone, name, otp });


// store OTP with expiry (5 minutes)
otpStore.set(phone, { otp, expiresAt: Date.now() + 5 * 60 * 1000, sentAt: Date.now() });


return res.json({ success: true, message: 'OTP sent' });
} catch (err) {
console.error('send-otp error:', err.response ? err.response.data : err.message);
return res.status(500).json({ success: false, message: 'Failed to send OTP' });
}
});


// POST /verify-otp
// body: { phone, otp }
app.post('/verify-otp', (req, res) => {
const { phone, otp } = req.body;
if (!phone || !otp) return res.status(400).json({ success: false, message: 'Phone and OTP required' });


const entry = otpStore.get(phone);
if (!entry) return res.status(400).json({ success: false, message: 'No OTP requested for this number' });


if (Date.now() > entry.expiresAt) {
otpStore.delete(phone);
return res.status(400).json({ success: false, message: 'OTP expired' });
}


if (entry.otp !== otp.toString()) {
return res.status(400).json({ success: false, message: 'Invalid OTP' });
}


// OTP correct — remove from store
otpStore.delete(phone);
return res.json({ success: true, message: 'OTP verified' });
});


app.listen(PORT, () => console.log(`✅ Server running on port ${PORT}`));