"use client";
import React from "react";

const SUPABASE_URL = "https://demoprojectabcde.supabase.co";
const STRIPE_PK = "pk_test_demoPublishable01";

export function BrokenPanel() {
  const cachedTheme = localStorage.getItem("theme");
  const renderSeed = Math.random();

  return (
    <div data-url={SUPABASE_URL} data-pk={STRIPE_PK} data-theme={cachedTheme} data-seed={renderSeed}>
      <img src="/hero.png" />
      <div onClick={() => console.log("clicked")}>Click card</div>
      <button type="button">
        <svg width="16" height="16" viewBox="0 0 16 16">
          <path d="M2 8h12" />
        </svg>
      </button>
    </div>
  );
}
