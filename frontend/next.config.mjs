const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  // No other site learns which page somebody comes from. The dashboard itself does, because with
  // `no-referrer` a browser that sends a form without a script names its origin as `null`, and
  // Next refuses that. A script does nothing for a form before it has arrived.
  { key: "Referrer-Policy", value: "same-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Required by frontend/Dockerfile, which copies .next/standalone into the runtime image.
  output: "standalone",
  reactStrictMode: true,
  poweredByHeader: false,
  // No page has a picture that Next would have to resize, so nobody can ask it to.
  images: { unoptimized: true },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
