import "./globals.css";
import Script from "next/script";

export const metadata = {
  title: "PhoenixMesh — Emergency Trust Plane",
  description: "Peer-witnessed emergency machine identity",
};

const themeScript = `
  try {
    const savedTheme = localStorage.getItem("phoenixmesh-theme");
    const theme = savedTheme === "light" || savedTheme === "dark"
      ? savedTheme
      : window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  } catch {}
`;

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <Script id="theme-init" strategy="beforeInteractive">
          {themeScript}
        </Script>
      </head>
      <body>{children}</body>
    </html>
  );
}
