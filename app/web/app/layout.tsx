import type { Metadata } from "next";

import "./globals.css";

import Nav from "../components/Nav";

export const metadata: Metadata = {
  title: {
    default: "Residence Visitor Access",
    template: "%s | Residence Visitor Access",
  },
  description:
    "University residence visitor registration, approval and access management system.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>
        <div className="app-shell">
          <Nav />

          <div className="app-content">
            {children}
          </div>
        </div>
      </body>
    </html>
  );
}