require("dotenv").config();
const crypto = require("crypto");
const ngrok = require("@ngrok/ngrok");
const express = require("express");
const jwksClient = require("jwks-rsa");


// checking if jwksUri exists in .env
if (!process.env.SPOT_JWKS_URI) {
  console.error("Missing SPOT_JWKS_URI in .env");
  process.exit(1);
}

// Paste the JWKS URI from Spot here (your org ID goes in place of {org id}).
// replace this URL if using trigger from a new Spot org
// https://jwks.spot.ai/webhooks/425/keys.json is jwks for "Spot Demo - Sales" org, "DEMO: Possible Vehicle Break-in Agent"

const client = jwksClient({
  jwksUri: process.env.SPOT_JWKS_URI,
  // timeout: 30000, // Defaults to 30s
});

/**
 * An example webhook listener to showcase how to receive Spot Webhook messages.
 */
const app = express();

// Keep the raw request body so the signature is checked against the exact
// bytes Spot sent, not a re-serialized copy of the parsed JSON.
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString("utf8");
    },
  })
);

app.post("/webhook", async (req, res) => {
  const meta = req.headers["spot-webhook-meta"];
  const signature = req.headers["spot-webhook-signature"];
  const payload = req.body;

  if (!signature || !meta) {
    console.log("Missing signature or headers");
    res.sendStatus(400);
    return;
  }

  console.log("Received webhook message", { meta, payload, signature });

  let verified = false;
  try {
    verified = await verifySignature(meta, req.rawBody, signature);
  } catch (err) {
    console.log("Signature verification error:", err.message);
  }

  if (!verified) {
    console.log("Invalid signature");
    res.sendStatus(400);
    return;
  }

  // doStuffWith(payload)
  console.log(payload);

  res.sendStatus(200);
});

const port = process.env.PORT || 9000;
app.listen(port, async () => {
  console.log(`Webhook listener started on port ${port}`);

  // Reads NGROK_AUTHTOKEN and NGROK_DOMAIN from your .env file.
  const listener = await ngrok.forward({
    port: Number(port),
    authtoken_from_env: true,
    domain: process.env.NGROK_DOMAIN,
  });
  console.log(`Ngrok started on ${listener.url()}/webhook`);
});

/**
 * Verify a Spot webhook signature.
 * Canonicalization (applies to both payload and meta):
 *   1. Start from the compact JSON string, keys in original order
 *   2. base64url-encode each
 *   3. Join [meta, payload] with a period
 * @param {string} rawMeta - the Spot-Webhook-Meta header
 * @param {string} rawPayload - the raw request body
 * @param {string} signature - the Spot-Webhook-Signature header (base64)
 * @returns {Promise<boolean>}
 */
async function verifySignature(rawMeta, rawPayload, signature) {
  const verifier = crypto.createVerify("RSA-SHA256");
  verifier.update(
    [rawMeta, rawPayload]
      .map((x) => Buffer.from(x, "utf8").toString("base64url"))
      .join(".")
  );

  const parsedHeader = JSON.parse(rawMeta);

  if (!verifyExpiry(parsedHeader.exp)) {
    console.log("Expired webhook message");
    return false;
  }

  const key = await client.getSigningKey(parsedHeader.kid);
  return verifier.verify(key.getPublicKey(), signature, "base64");
}

/**
 * Verify that a webhook message hasn't expired yet.
 * @param {number} expMeta - from the meta header; epoch seconds
 */
function verifyExpiry(expMeta) {
  return expMeta > Date.now() / 1000;
}