import {
  Component,
  StrictMode,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { createRoot } from "react-dom/client";
import { ConvexProvider, ConvexReactClient } from "convex/react";
import * as Sentry from "@sentry/react";
import "@fontsource-variable/geist";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "./styles.css";
import App, { Logo } from "./App";

const dsn = import.meta.env.VITE_SENTRY_DSN as string | undefined;
if (dsn) {
  Sentry.init({
    dsn,
    tracesSampleRate: 0,
    beforeSend(event) {
      if (event.request?.url)
        event.request.url = event.request.url.split("#")[0];
      delete event.user;
      return event;
    },
  });
}

class Boundary extends Component<{ children: ReactNode }, { error: boolean }> {
  state = { error: false };
  static getDerivedStateFromError() {
    return { error: true };
  }
  componentDidCatch(error: Error) {
    if (dsn) Sentry.captureException(error);
  }
  render() {
    if (this.state.error) {
      return (
        <main className="fatal">
          <Logo />
          <h1>The console could not load</h1>
          <p>Check your connection and reload the page.</p>
          <button
            className="button primary"
            onClick={() => window.location.reload()}
          >
            Reload
          </button>
        </main>
      );
    }
    return this.props.children;
  }
}

const url = import.meta.env.VITE_CONVEX_URL as string | undefined;
const client = url ? new ConvexReactClient(url) : null;

function Root() {
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return localStorage.getItem("taintline-theme") === "light"
        ? "light"
        : "dark";
    } catch {
      return "dark";
    }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("taintline-theme", theme);
    } catch {
      /* Storage may be unavailable. */
    }
  }, [theme]);
  if (!client) {
    return (
      <main className="fatal">
        <Logo />
        <h1>Connect a Convex deployment</h1>
        <p>Set VITE_CONVEX_URL and rebuild the application.</p>
      </main>
    );
  }
  return (
    <Boundary>
      <ConvexProvider client={client}>
        <App
          theme={theme}
          toggleTheme={() => setTheme(theme === "dark" ? "light" : "dark")}
        />
      </ConvexProvider>
    </Boundary>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
