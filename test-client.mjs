import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";

const privateKey = process.env.TEST_PRIVATE_KEY;
if (!privateKey) throw new Error("Set TEST_PRIVATE_KEY=0x... in your terminal");

const account = privateKeyToAccount(privateKey);

const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
  schemes: [
    {
      network: "eip155:84532", // Base Sepolia testnet (matches your server)
      client: new ExactEvmScheme(account),
    },
  ],
});

console.log("Making paid request to /v1/gate/dependencies...");

const response = await fetchWithPayment(
  "https://clip-changing-treasure-dpi.trycloudflare.com/v1/gate/dependencies",
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      packages: [{ name: "lodash", version: "4.17.20", ecosystem: "npm" }],
    }),
  }
);

console.log("Status:", response.status);
console.log("Payment-Response:", response.headers.get("PAYMENT-RESPONSE"));
console.log("Body:", JSON.stringify(await response.json(), null, 2));
