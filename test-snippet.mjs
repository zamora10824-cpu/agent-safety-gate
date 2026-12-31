import { wrapFetchWithPaymentFromConfig } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm";
import { privateKeyToAccount } from "viem/accounts";

const privateKey = process.env.TEST_PRIVATE_KEY;
if (!privateKey) throw new Error("Set TEST_PRIVATE_KEY");

const account = privateKeyToAccount(privateKey);
const fetchWithPayment = wrapFetchWithPaymentFromConfig(fetch, {
  schemes: [{ network: "eip155:84532", client: new ExactEvmScheme(account) }],
});

const response = await fetchWithPayment(
  "https://clip-changing-treasure-dpi.trycloudflare.com/v1/gate/snippet",
  {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ language: "js", code: "eval(userInput);" }),
  }
);

console.log("Status:", response.status);
console.log("Body:", JSON.stringify(await response.json(), null, 2));
