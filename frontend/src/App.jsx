import { useEffect, useMemo, useState } from "react";
import { io } from "socket.io-client";
import {
  decryptMessage,
  encryptMessage,
  generateKeyPair
} from "./crypto";

const API_URL = "http://localhost:4000";

function authHeaders(token) {
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${token}`
  };
}

function App() {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState(localStorage.getItem("sechat_token") || "");
  const [me, setMe] = useState(() => {
    const raw = localStorage.getItem("sechat_user");
    return raw ? JSON.parse(raw) : null;
  });

  const [users, setUsers] = useState([]);
  const [selectedPeerId, setSelectedPeerId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");

  const selectedPeer = useMemo(
    () => users.find((u) => u.id === selectedPeerId) || null,
    [users, selectedPeerId]
  );

  const privateKey = me ? localStorage.getItem(`sechat_private_${me.username}`) : null;

  useEffect(() => {
    if (!token) {
      return undefined;
    }

    const socket = io(API_URL, {
      auth: { token }
    });

    socket.on("message:new", (msg) => {
      if (!selectedPeerId) {
        return;
      }
      if (msg.senderId === selectedPeerId || msg.recipientId === selectedPeerId) {
        setMessages((prev) => [...prev, msg]);
      }
    });

    return () => socket.disconnect();
  }, [token, selectedPeerId]);

  async function fetchUsers(currentToken) {
    const response = await fetch(`${API_URL}/api/users`, {
      headers: authHeaders(currentToken)
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Could not fetch users");
    }
    setUsers(data.users);
    if (!selectedPeerId && data.users.length) {
      setSelectedPeerId(data.users[0].id);
    }
  }

  async function fetchMessages(currentToken, peerId) {
    const response = await fetch(`${API_URL}/api/messages/${peerId}`, {
      headers: authHeaders(currentToken)
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "Could not fetch messages");
    }
    setMessages(data.messages);
  }

  useEffect(() => {
    if (!token) {
      return;
    }
    fetchUsers(token).catch((e) => setError(e.message));
  }, [token]);

  useEffect(() => {
    if (!token || !selectedPeerId) {
      return;
    }
    fetchMessages(token, selectedPeerId).catch((e) => setError(e.message));
  }, [token, selectedPeerId]);

  async function handleSignup(event) {
    event.preventDefault();
    setError("");

    try {
      const pair = generateKeyPair();
      localStorage.setItem(`sechat_private_${username}`, pair.privateKey);

      const response = await fetch(`${API_URL}/api/auth/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username,
          password,
          publicKey: pair.publicKey
        })
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Signup failed");
      }

      localStorage.setItem("sechat_token", data.token);
      localStorage.setItem("sechat_user", JSON.stringify(data.user));
      setToken(data.token);
      setMe(data.user);
      setPassword("");
    } catch (e) {
      setError(e.message);
    }
  }

  async function handleLogin(event) {
    event.preventDefault();
    setError("");

    try {
      const response = await fetch(`${API_URL}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Login failed");
      }

      const localPrivate = localStorage.getItem(`sechat_private_${data.user.username}`);
      if (!localPrivate) {
        throw new Error("No local private key found for this user on this device");
      }

      localStorage.setItem("sechat_token", data.token);
      localStorage.setItem("sechat_user", JSON.stringify(data.user));
      setToken(data.token);
      setMe(data.user);
      setPassword("");
    } catch (e) {
      setError(e.message);
    }
  }

  async function handleSendMessage(event) {
    event.preventDefault();
    if (!token || !me || !selectedPeer || !privateKey || !draft.trim()) {
      return;
    }

    setError("");
    try {
      const encrypted = encryptMessage(draft.trim(), privateKey, selectedPeer.publicKey);
      const response = await fetch(`${API_URL}/api/messages`, {
        method: "POST",
        headers: authHeaders(token),
        body: JSON.stringify({
          recipientId: selectedPeer.id,
          ciphertext: encrypted.ciphertext,
          nonce: encrypted.nonce,
          senderPublicKey: me.publicKey
        })
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Failed to send message");
      }

      setMessages((prev) => [...prev, data.message]);
      setDraft("");
    } catch (e) {
      setError(e.message);
    }
  }

  function logout() {
    localStorage.removeItem("sechat_token");
    localStorage.removeItem("sechat_user");
    setToken("");
    setMe(null);
    setUsers([]);
    setMessages([]);
    setSelectedPeerId(null);
    setUsername("");
    setPassword("");
    setError("");
  }

  if (!token || !me) {
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <h1>Sechat</h1>
          <p>Simple end-to-end encrypted messaging demo.</p>

          <div className="tabs">
            <button className={mode === "login" ? "active" : ""} onClick={() => setMode("login")}>Login</button>
            <button className={mode === "signup" ? "active" : ""} onClick={() => setMode("signup")}>Signup</button>
          </div>

          <form onSubmit={mode === "signup" ? handleSignup : handleLogin}>
            <label>
              Username
              <input value={username} onChange={(e) => setUsername(e.target.value)} required />
            </label>
            <label>
              Password
              <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            </label>
            <button type="submit">{mode === "signup" ? "Create account" : "Login"}</button>
          </form>
          {error ? <p className="error">{error}</p> : null}
        </div>
      </div>
    );
  }

  return (
    <div className="chat-shell">
      <aside className="sidebar">
        <div className="me">
          <strong>{me.username}</strong>
          <button onClick={logout}>Logout</button>
        </div>
        <h2>People</h2>
        <ul>
          {users.map((u) => (
            <li key={u.id}>
              <button
                className={u.id === selectedPeerId ? "active" : ""}
                onClick={() => setSelectedPeerId(u.id)}
              >
                {u.username}
              </button>
            </li>
          ))}
        </ul>
      </aside>

      <main className="chat-main">
        <header>
          <h2>{selectedPeer ? `Chat with ${selectedPeer.username}` : "Select a person"}</h2>
        </header>

        <section className="messages">
          {messages.map((m) => {
            const mine = m.senderId === me.id;
            const text = mine
              ? decryptMessage(m.ciphertext, m.nonce, selectedPeer?.publicKey || "", privateKey)
              : decryptMessage(m.ciphertext, m.nonce, m.senderPublicKey, privateKey);

            return (
              <article key={m.id} className={mine ? "msg mine" : "msg"}>
                <p>{text}</p>
                <small>{new Date(m.createdAt).toLocaleTimeString()}</small>
              </article>
            );
          })}
        </section>

        <form className="composer" onSubmit={handleSendMessage}>
          <input
            placeholder="Type an encrypted message..."
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            disabled={!selectedPeer}
          />
          <button type="submit" disabled={!selectedPeer}>Send</button>
        </form>
        {error ? <p className="error">{error}</p> : null}
      </main>
    </div>
  );
}

export default App;
