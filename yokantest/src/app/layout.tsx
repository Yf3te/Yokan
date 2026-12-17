import type { Metadata } from "next";
import "@/utils/serverBrowserApiGuard";
import localFont from "next/font/local";
import "./globals.css";
import { AntdRegistry } from '@ant-design/nextjs-registry';
import Providers from './providers';
import { AppLayout } from '../components/layout/AppLayout';
import ErrorBoundary from '../components/ErrorBoundary';

const inter = localFont({
  src: [
    {
      path: "../fonts/Inter-Regular.woff2",
      weight: "400",
      style: "normal",
    },
  ],
  fallback: ["-apple-system", "BlinkMacSystemFont", "Segoe UI", "Helvetica", "Arial", "sans-serif"],
});

export const metadata: Metadata = {
  title: "Yokan安全平台",
  description: "安全测试和漏洞扫描平台",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="zh-CN">
      <body className={inter.className}>
        <ErrorBoundary>
          <AntdRegistry>
            <Providers>
              <AppLayout>
                {children}
              </AppLayout>
            </Providers>
          </AntdRegistry>
        </ErrorBoundary>
      </body>
    </html>
  );
}
