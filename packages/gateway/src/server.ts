import { Aegis402FirewallEngine, type ConcordiumNetworkId } from "@aegis402/core";
import { createAegisGatewayApp } from "./app.js";

const port = Number(process.env.AEGIS_GATEWAY_PORT ?? 4040);
const network = (process.env.AEGIS_CONCORDIUM_NETWORK ?? "testnet") as ConcordiumNetworkId;
const sponsorAddr = process.env.AEGIS_FACILITATOR_ADDRESS?.trim();
const sponsorKey = process.env.AEGIS_FACILITATOR_PRIVATE_KEY?.trim();
const payToAddress = process.env.AEGIS_PAY_TO_ADDRESS?.trim();

const engine = new Aegis402FirewallEngine({
  network,
  payToAddress,
  liveFacilitator:
    sponsorAddr && sponsorKey
      ? { address: sponsorAddr, privateKeyHex: sponsorKey }
      : undefined,
});

const { app } = createAegisGatewayApp({ engine });

app.listen(port, () => {
  console.log(
    JSON.stringify({
      event: "aegis402_gateway_started",
      port,
      network,
      settlementMode: engine.settlementMode,
      feePayer: engine.feePayerAddress,
      payTo: engine.payToAddress,
    }),
  );
});
