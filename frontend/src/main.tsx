import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "@fontsource-variable/inter";
import "./design-system/global.css";
import { App } from "./app/App";
import { AuthProvider } from "./app/auth/AuthContext";
import { ConfigProvider } from "./config/ConfigContext";
import { loadConfig } from "./config/config";
import { FeedbackProvider } from "./design-system";

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: true, staleTime: 5000 } },
});

const root = createRoot(document.getElementById("root")!);

loadConfig()
  .then((config) =>
    root.render(
      <StrictMode>
        <ConfigProvider value={config}>
          <QueryClientProvider client={queryClient}>
            <FeedbackProvider>
              <AuthProvider>
                <App />
              </AuthProvider>
            </FeedbackProvider>
          </QueryClientProvider>
        </ConfigProvider>
      </StrictMode>,
    ),
  )
  .catch((e: unknown) => {
    root.render(
      <div style={{ padding: 40, fontFamily: "system-ui", color: "#eef2fb" }}>
        <h1>Configuration error</h1>
        <p>public/config.json could not be loaded or is invalid:</p>
        <pre>{e instanceof Error ? e.message : String(e)}</pre>
      </div>,
    );
  });
