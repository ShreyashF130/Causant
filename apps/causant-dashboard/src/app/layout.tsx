import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({ subsets: ["latin"], variable: "--font-sans" });
const jetbrainsMono = JetBrains_Mono({ subsets: ["latin"], variable: "--font-mono" });

export const metadata: Metadata = {
  title: "Causant v2 | Industrial Zero-Trust Dynamic Context Taint Security for AI Swarms",
  description: "Unlock write-capable AI agents without getting owned. Cryptographically seal agent intent, track transitive taint across multi-agent swarms with 64-byte CCE, and sever unauthorized egress in 0.14ms.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`dark ${inter.variable} ${jetbrainsMono.variable}`}>
      <body className={`${inter.className} font-sans bg-[#050505] text-zinc-100 antialiased selection:bg-white selection:text-black`}>
        {children}
      </body>
    </html>
  );
}