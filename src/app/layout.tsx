import type { Metadata } from "next";
import { Inter, Space_Grotesk, JetBrains_Mono } from "next/font/google";
import "./globals.css";

// Fonts are self-hosted by Next at build time → no runtime calls to Google.
// (A zero-knowledge tool that phoned home for a font would be a bad look.)
const inter = Inter({ subsets: ["latin"], variable: "--vs-sans", display: "swap" });
const grotesk = Space_Grotesk({ subsets: ["latin"], variable: "--vs-display", display: "swap" });
const mono = JetBrains_Mono({ subsets: ["latin"], variable: "--vs-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "VaultStuff — one-time, end-to-end-encrypted secret links", template: "%s · VaultStuff" },
  description:
    "A free, open-source Bitwarden Send / OneTimeSecret / Privnote alternative. Share a password, key, or note as a one-time, end-to-end-encrypted link that self-destructs after it's read. Zero-knowledge: the server never sees the plaintext or the key.",
};

const fontVars = [inter.variable, grotesk.variable, mono.variable].join(" ");

// Restore the saved theme before paint to avoid a flash of the wrong palette.
const themeScript = `(function(){try{var t=localStorage.getItem("vs-theme");if(t==="dark"||(!t&&matchMedia("(prefers-color-scheme: dark)").matches))document.documentElement.classList.add("dark")}catch(e){}})();`;

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className={fontVars}>{children}</body>
    </html>
  );
}
