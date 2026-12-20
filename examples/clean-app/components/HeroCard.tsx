"use client";
import React, { useEffect, useState } from "react";

export function HeroCard() {
  const [theme, setTheme] = useState("light");

  useEffect(() => {
    const saved = window.localStorage.getItem("theme");
    if (saved) setTheme(saved);
  }, []);

  return (
    <section data-theme={theme}>
      <img src="/og-image.png" alt="PulseKit dashboard preview" width={1200} height={630} />
      <button type="button" aria-label="Toggle color theme" onClick={() => setTheme("dark")}>
        <svg width="16" height="16" viewBox="0 0 16 16">
          <circle cx="8" cy="8" r="6" />
        </svg>
      </button>
    </section>
  );
}
