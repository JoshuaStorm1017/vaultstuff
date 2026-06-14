import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // VaultStuff is local-first and self-hosted: no telemetry, no external services.
  // The crypto is done entirely in the browser; the server only stores ciphertext.
  reactStrictMode: true,
};

export default nextConfig;
