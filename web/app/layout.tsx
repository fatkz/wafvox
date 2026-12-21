import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";
import { cookies } from "next/headers";
import { connection } from "next/server";
import { AppProvider } from "@/components/app";
import { LANG_COOKIE, THEME_COOKIE, parseLang, parseTheme } from "@/lib/prefs";
import { productName } from "@/lib/product";
import "@fontsource-variable/inter/wght.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  await connection();
  return { title: productName(), robots: { index: false, follow: false } };
}

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  colorScheme: "light dark",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  const jar = await cookies();
  const lang = parseLang(jar.get(LANG_COOKIE)?.value);
  const theme = parseTheme(jar.get(THEME_COOKIE)?.value);
  return (
    <html lang={lang} data-theme={theme === "system" ? undefined : theme}>
      <body>
        <AppProvider lang={lang} theme={theme} product={productName()}>
          {children}
        </AppProvider>
      </body>
    </html>
  );
}
