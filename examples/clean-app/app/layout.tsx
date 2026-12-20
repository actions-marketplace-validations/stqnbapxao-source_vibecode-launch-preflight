import React from "react";
import { HeroCard } from "../components/HeroCard";

export const metadata = {
  title: "PulseKit — Launch Analytics",
  description: "Production-ready telemetry dashboard with RLS-protected Supabase tables.",
  openGraph: {
    title: "PulseKit — Launch Analytics",
    description: "Production-ready telemetry dashboard with RLS-protected Supabase tables.",
    images: [{ url: "/og-image.png", width: 1200, height: 630 }]
  }
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <HeroCard />
        {children}
      </body>
    </html>
  );
}
