const express = require('express');
const axios = require('axios');
const crypto = require('crypto'); // For security verification

const app = express();
app.use(express.json()); // Middleware to parse JSON bodies

// --- CONFIGURATION ---
// You will get these details from the MyGate Developer Portal
const MYGATE_API_URL = 'https://api.mygate.com/v1/external/approval/trigger'; 
const API_KEY = process.env.MYGATE_API_KEY;
const WEBHOOK_SECRET = process.env.MYGATE_WEBHOOK_SECRET;

/**
 * 1. OUTBOUND: Trigger an approval request
 * Call this function when you want to ask a resident for permission.
 */
async function triggerMyGateApproval(visitorName, residentId, purpose) {
    try {
        const payload = {
            resident_id: residentId,
            visitor_details: {
                name: visitorName,
                purpose: purpose,
                timestamp: new Date().toISOString()
            },
            // This is where MyGate will send the response
            callback_url: 'https://your-domain.com/api/webhooks/mygate' 
        };

        const response = await axios.post(MYGATE_API_URL, payload, {
            headers: {
                'Authorization': `Bearer ${API_KEY}`,
                'Content-Type': 'application/json'
            }
        });

        console.log('Approval Request Sent. Request ID:', response.data.request_id);
        return response.data.request_id;

    } catch (error) {
        console.error('Failed to trigger approval:', error.response ? error.response.data : error.message);
        throw error;
    }
}

/**
 * 2. INBOUND: Handle the Webhook Response
 * MyGate calls this endpoint when the user clicks 'Approve' or 'Deny'.
 */
app.post('/api/webhooks/mygate', (req, res) => {
    const signature = req.headers['x-mygate-signature'];
    const eventData = req.body;

    // A. Security Check: Verify the webhook actually came from MyGate
    if (!verifySignature(eventData, signature)) {
        console.warn('Invalid signature received. Potential spoofing attempt.');
        return res.status(401).send('Unauthorized');
    }

    // B. Handle the decision
    const { request_id, status, reviewer_comment } = eventData;

    console.log(`Update received for Request ${request_id}: ${status}`);

    if (status === 'APPROVED') {
        // TODO: Unlock the door / Allow access in your system
        console.log('>> ACCESS GRANTED');
    } else if (status === 'DENIED') {
        // TODO: Log denial / Notify visitor
        console.log('>> ACCESS DENIED');
    }

    // Always return 200 OK quickly so MyGate knows you received the message
    res.status(200).send({ received: true });
});

/**
 * Helper: Signature Verification (HMAC SHA256)
 * Standard practice to ensure data integrity.
 */
function verifySignature(payload, signature) {
    if (!WEBHOOK_SECRET) return true; // Skip if no secret set (Dev mode)
    
    const hmac = crypto.createHmac('sha256', WEBHOOK_SECRET);
    const digest = hmac.update(JSON.stringify(payload)).digest('hex');
    
    // In production, use crypto.timingSafeEqual to prevent timing attacks
    return signature === digest;
}

// Start the server
const PORT = 3000;
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
    
    // For testing purposes, trigger a mock request immediately on startup
    // triggerMyGateApproval("John Doe", "FLAT-101", "Delivery");
});
