import { createContext, useCallback, useContext, useEffect, useState } from "react";

const TOKEN_STORAGE_KEY = "sentinel_token";
const USERNAME_STORAGE_KEY = "sentinel_username";

export const AuthContext = createContext({
  token: null,
  username: null,
  isAuthenticated: false,
  login: async () => {},
  logout: () => {},
});

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => {
    try {
      return localStorage.getItem(TOKEN_STORAGE_KEY);
    } catch {
      return null;
    }
  });
  const [username, setUsername] = useState(() => {
    try {
      return localStorage.getItem(USERNAME_STORAGE_KEY);
    } catch {
      return null;
    }
  });

  const logout = useCallback(() => {
    setToken(null);
    setUsername(null);
    try {
      localStorage.removeItem(TOKEN_STORAGE_KEY);
      localStorage.removeItem(USERNAME_STORAGE_KEY);
    } catch {}
  }, []);

  const login = useCallback((nextToken, nextUsername) => {
    setToken(nextToken);
    setUsername(nextUsername);
    try {
      localStorage.setItem(TOKEN_STORAGE_KEY, nextToken);
      localStorage.setItem(USERNAME_STORAGE_KEY, nextUsername);
    } catch {}
  }, []);

  // A token issued by a previous backend run (different JWT secret) or one
  // that has simply expired both come back as 401 from any endpoint - treat
  // that as "this session is over" and drop back to the login screen.
  useEffect(() => {
    function onUnauthorized() {
      logout();
    }
    window.addEventListener("sentinel-unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentinel-unauthorized", onUnauthorized);
  }, [logout]);

  return (
    <AuthContext.Provider value={{ token, username, isAuthenticated: !!token, login, logout }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}

/**
 * fetch() wrapper that attaches the stored bearer token to every request and
 * broadcasts a "sentinel-unauthorized" event on a 401 response, so the auth
 * provider (above) can log the user out in one place instead of every call
 * site having to check `res.status === 401` itself.
 */
export async function authFetch(url, options = {}) {
  let token = null;
  try {
    token = localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {}

  const headers = { ...(options.headers || {}) };
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const res = await fetch(url, { ...options, headers });
  if (res.status === 401) {
    window.dispatchEvent(new Event("sentinel-unauthorized"));
  }
  return res;
}
