"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { TrustConsole, Simulation, type TrustState } from "./trust-console";

type Peer = { id: string; label: string; fingerprint: string; status: string };
type Event = {
  sequence: number;
  timestamp: string;
  event_type: string;
  actor: string;
  current_hash: string;
  payload: Record<string, unknown>;
};
type Capsule = {
  capsule_id: string;
  workload_id: string;
  image_digest: string;
  config_hash: string;
  hash: string;
  status: string;
  witness_signatures?: unknown[];
};
type Epoch = {
  epoch_id: string;
  incident_id: string;
  status: string;
  expires_at: string;
  approved_peer_ids?: string[];
  ephemeral_issuer_public_key: string;
  maximum_credential_ttl_seconds: number;
} | null;
type MeshLink = {
  source: string;
  target: string;
  transport: string;
  verified: boolean;
};
type MeshNode = {
  peer_id: string;
  libp2p_peer_id: string;
  listen_addresses: string[];
};
type State = TrustState & {
  primary_iam: string;
  application_status: string;
  recovery_mesh: string;
  security_level: string;
  quorum: { votes: number; threshold: number };
  peers: Peer[];
  capsules: Capsule[];
  epoch: Epoch;
  events: Event[];
  mesh_links?: MeshLink[];
  mesh_nodes?: MeshNode[];
};
type Theme = "light" | "dark";

const API = process.env.NEXT_PUBLIC_COORDINATOR_URL || "http://localhost:8080";
const PAYMENT = process.env.NEXT_PUBLIC_PAYMENT_URL || "http://localhost:8082";
const views = [
  "Overview",
  "Peers",
  "Trust & AI",
  "Capsules",
  "Recovery",
  "Identity",
  "Audit",
  "Attack lab",
  "Simulation",
];

function stateTone(value: string) {
  if (
    [
      "HEALTHY",
      "ONLINE",
      "ACTIVE",
      "SECURE",
      "VERIFIED",
      "KNOWN_GOOD",
    ].includes(value)
  )
    return "positive";
  if (
    ["COMPROMISED", "DOWN", "QUARANTINED", "REVOKED", "FAILED"].includes(value)
  )
    return "negative";
  if (["DEGRADED", "SAFE_MODE", "SUSPECT", "VOTING", "OFFLINE"].includes(value))
    return "caution";
  return "neutral";
}
function clipped(value = "", length = 22) {
  return value.length > length ? `${value.slice(0, length)}…` : value || "—";
}
function Status({ label, value }: { label: string; value: string }) {
  return (
    <div className="status">
      <span>{label}</span>
      <strong className={stateTone(value)}>
        <i />
        {value.replaceAll("_", " ")}
      </strong>
    </div>
  );
}

export default function Home() {
  const [data, setData] = useState<State | null>(null);
  const [view, setView] = useState("Overview");
  const [theme, setTheme] = useState<Theme>("light");
  const [busy, setBusy] = useState("");
  const [message, setMessage] = useState("Connecting to the recovery plane…");
  useEffect(() => {
    const currentTheme = document.documentElement.dataset.theme;
    setTheme(currentTheme === "dark" ? "dark" : "light");
  }, []);
  function toggleTheme() {
    const nextTheme: Theme = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = nextTheme;
    document.documentElement.style.colorScheme = nextTheme;
    localStorage.setItem("phoenixmesh-theme", nextTheme);
    setTheme(nextTheme);
  }
  const refresh = useCallback(async () => {
    try {
      const response = await fetch(`${API}/api/state`, { cache: "no-store" });
      if (!response.ok)
        throw new Error(`Coordinator returned ${response.status}`);
      setData(await response.json());
    } catch (error) {
      setMessage(`Coordinator unavailable — ${String(error)}`);
    }
  }, []);
  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 1500);
    return () => clearInterval(timer);
  }, [refresh]);
  useEffect(() => {
    const stream = new EventSource(`${API}/api/events`);
    stream.addEventListener("security", refresh);
    return () => stream.close();
  }, [refresh]);
  async function mutate(label: string, url: string) {
    setBusy(label);
    try {
      const response = await fetch(url, { method: "POST" });
      const body = await response.json();
      if (!response.ok)
        throw new Error(body.error || `Request failed (${response.status})`);
      setMessage(body.message || `${label} completed by the backend`);
      await refresh();
    } catch (error) {
      setMessage(String(error));
    } finally {
      setBusy("");
    }
  }
  const action = (name: string) => mutate(name, `${API}/api/actions/${name}`);
  const vote = (peer: string) =>
    mutate(`vote-${peer}`, `${API}/api/recovery/vote/${peer}`);
  async function payment() {
    setBusy("payment");
    try {
      const response = await fetch(`${PAYMENT}/api/pay`, { method: "POST" });
      const body = await response.json();
      if (!response.ok)
        throw new Error(body.error || "Ledger rejected the request");
      setMessage(
        `Ledger accepted transaction ${body.ledger.transaction_id} using ${body.identity_source.replaceAll("_", " ").toLowerCase()}.`,
      );
    } catch (error) {
      setMessage(`Payment failed — ${String(error)}`);
    } finally {
      setBusy("");
      await refresh();
    }
  }
  const headline = useMemo(() => {
    if (!data) return "Connecting.";
    if (data.epoch?.status === "ACTIVE") return "Trust restored. Temporarily.";
    if (data.primary_iam === "COMPROMISED")
      return "The workloads are alive. Trust is not.";
    return "Machine trust is healthy.";
  }, [data]);
  const epochSeconds = data?.epoch
    ? Math.max(
        0,
        Math.floor(
          (new Date(data.epoch.expires_at).getTime() - Date.now()) / 1000,
        ),
      )
    : 0;
  if (!data)
    return (
      <main className="loading">
        <div className="brandMark">P</div>
        <h1>PhoenixMesh</h1>
        <p>{message}</p>
      </main>
    );

  return (
    <main>
      <header className="siteHeader">
        <a className="brand" href="#top">
          <span className="brandMark">P</span>
          <b>PhoenixMesh</b>
        </a>
        <nav aria-label="Dashboard views">
          {views.map((item) => (
            <button
              key={item}
              className={view === item ? "selected" : ""}
              onClick={() => setView(item)}
            >
              {item}
            </button>
          ))}
        </nav>
        <div className="headerActions">
          <div className={`health ${stateTone(data.security_level)}`}>
            <i />
            {data.security_level.replaceAll("_", " ")}
          </div>
          <button
            className="themeToggle"
            type="button"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
            title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
          >
            {theme === "dark" ? (
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <circle cx="12" cy="12" r="4" />
                <path d="M12 2v2M12 20v2M4.93 4.93l1.42 1.42M17.65 17.65l1.42 1.42M2 12h2M20 12h2M4.93 19.07l1.42-1.42M17.65 6.35l1.42-1.42" />
              </svg>
            ) : (
              <svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M20.5 14.1A8.3 8.3 0 0 1 9.9 3.5 8.5 8.5 0 1 0 20.5 14.1Z" />
              </svg>
            )}
          </button>
        </div>
      </header>
      <section className="intro" id="top">
        <p className="eyebrow">Emergency machine trust</p>
        <h1>{headline}</h1>
        <p className="lede">
          Five independent peers preserve a path back to trusted communication
          when the primary identity authority cannot be trusted.
        </p>
        <div className="primaryActions">
          <button className="primary" onClick={payment} disabled={!!busy}>
            Run payment
          </button>
          {data.primary_iam === "HEALTHY" ? (
            <button onClick={() => action("compromise-iam")} disabled={!!busy}>
              Withdraw IAM trust
            </button>
          ) : (
            <button
              onClick={() => mutate("declare", `${API}/api/recovery/declare`)}
              disabled={!!busy}
            >
              Declare recovery
            </button>
          )}
        </div>
      </section>
      <section className="statusRow">
        <Status label="Primary IAM" value={data.primary_iam} />
        <Status label="Application" value={data.application_status} />
        <Status label="Recovery plane" value={data.recovery_mesh} />
        <Status
          label="Signed quorum"
          value={`${data.quorum.votes} / ${data.quorum.threshold}`}
        />
      </section>
      <div className="toast" role="status">
        <span>{message}</span>
        <small>Live backend result</small>
      </div>

      {view === "Trust & AI" && <TrustConsole data={data} busy={busy} mutate={mutate} api={API} />}
      {view === "Simulation" && <Simulation />}

      {view === "Overview" && (
        <div className="layout">
          <section className="card wide">
            <CardTitle
              title="Peer network"
              detail={`${data.mesh_links?.length || 0} verified libp2p links`}
            />
            <Topology peers={data.peers} links={data.mesh_links || []} />
            <div className="transport">
              <span>Transport</span>
              <b>
                {data.mesh_nodes?.length
                  ? "libp2p · Noise · GossipSub · mDNS"
                  : "Awaiting peer evidence"}
              </b>
            </div>
          </section>
          <section className="card">
            <CardTitle title="Authorization" detail="Fixed threshold" />
            <div className="quorum">
              <strong>{data.quorum.votes}</strong>
              <span>of {data.quorum.threshold} signatures</span>
              <div>
                <i
                  style={{
                    width: `${Math.min(100, (data.quorum.votes / data.quorum.threshold) * 100)}%`,
                  }}
                />
              </div>
            </div>
            <p className="support">
              The threshold never lowers to preserve availability. If fewer than
              three trusted signers remain, new recovery authority stops.
            </p>
            {data.epoch && (
              <dl className="facts">
                <div>
                  <dt>Incident</dt>
                  <dd>{data.epoch.incident_id}</dd>
                </div>
                <div>
                  <dt>Epoch</dt>
                  <dd>{data.epoch.status}</dd>
                </div>
                <div>
                  <dt>Expires</dt>
                  <dd>{epochSeconds}s</dd>
                </div>
              </dl>
            )}
          </section>
          <section className="card full">
            <CardTitle title="Autonomous trust control" detail={data.automation?.enabled ? "Auto recovery enabled" : "Manual recovery"} />
            <p className="support">Selected signers: {data.automation?.selected_signers?.join(" · ") || "Awaiting fresh proofs"}. {data.automation?.switches || 0} signer changes. Local AI: {data.analyst?.status || "not connected"}.</p>
            <button onClick={() => setView("Trust & AI")}>Inspect trust evidence and AI analysis</button>
          </section>
          <section className="card full">
            <CardTitle
              title="What actually happened"
              detail="Signed, hash-linked events"
            />
            <EventList events={data.events.slice(-7).reverse()} />
          </section>
        </div>
      )}
      {view === "Peers" && (
        <section className="page card">
          <CardTitle
            title="Recovery peers"
            detail="Pre-registered identities only"
          />
          <div className="peerList">
            {data.peers.map((peer) => {
              const mesh = data.mesh_nodes?.find(
                (node) => node.peer_id === peer.id,
              );
              return (
                <article key={peer.id}>
                  <div>
                    <span className={`peerDot ${stateTone(peer.status)}`} />
                    <div>
                      <h3>{peer.label}</h3>
                      <p>{peer.status.toLowerCase()} · witness and signer</p>
                    </div>
                  </div>
                  <dl>
                    <dt>Membership fingerprint</dt>
                    <dd>{peer.fingerprint}</dd>
                    <dt>libp2p identity</dt>
                    <dd>{clipped(mesh?.libp2p_peer_id, 34)}</dd>
                    <dt>Observed links</dt>
                    <dd>
                      {data.mesh_links?.filter(
                        (link) =>
                          link.source === peer.id || link.target === peer.id,
                      ).length || 0}
                    </dd>
                  </dl>
                </article>
              );
            })}
          </div>
        </section>
      )}
      {view === "Capsules" && (
        <section className="page card">
          <CardTitle
            title="Known-good state"
            detail="Canonical, peer-witnessed records"
          />
          {data.capsules.map((capsule) => (
            <article className="capsule" key={capsule.capsule_id}>
              <div>
                <p className="eyebrow">{capsule.workload_id}</p>
                <h2>
                  {capsule.status === "KNOWN_GOOD"
                    ? "Eligible for recovery"
                    : "Not trusted yet"}
                </h2>
                <p>
                  {capsule.witness_signatures?.length || 0} peer signatures
                  witness this immutable workload state.
                </p>
              </div>
              <dl>
                <dt>Image digest</dt>
                <dd>{capsule.image_digest}</dd>
                <dt>Configuration</dt>
                <dd>{capsule.config_hash}</dd>
                <dt>Capsule hash</dt>
                <dd>{capsule.hash}</dd>
              </dl>
            </article>
          ))}
        </section>
      )}
      {view === "Recovery" && (
        <section className="page card">
          <CardTitle
            title="Recovery authorization"
            detail={data.epoch?.status || "No active incident"}
          />
          <div className="recoveryHero">
            <strong>
              {data.quorum.votes} / {data.quorum.threshold}
            </strong>
            <p>independent Ed25519 approvals</p>
          </div>
          <div className="voteRow">
            <button
              className="primary"
              onClick={() => mutate("declare", `${API}/api/recovery/declare`)}
              disabled={!!busy || data.epoch?.status === "ACTIVE"}
            >
              Declare incident
            </button>
            {data.peers.map((peer) => (
              <button
                key={peer.id}
                onClick={() => vote(peer.id)}
                disabled={
                  !!busy ||
                  data.epoch?.approved_peer_ids?.includes(peer.id) ||
                  peer.status !== "VERIFIED"
                }
              >
                {data.epoch?.approved_peer_ids?.includes(peer.id)
                  ? "Signed"
                  : `Approve ${peer.id}`}
              </button>
            ))}
          </div>
          {data.epoch && (
            <dl className="detailGrid">
              <div>
                <dt>Incident</dt>
                <dd>{data.epoch.incident_id}</dd>
              </div>
              <div>
                <dt>Epoch</dt>
                <dd>{data.epoch.epoch_id}</dd>
              </div>
              <div>
                <dt>Maximum credential life</dt>
                <dd>{data.epoch.maximum_credential_ttl_seconds}s</dd>
              </div>
              <div>
                <dt>Epoch expires</dt>
                <dd>{epochSeconds}s</dd>
              </div>
              <div className="span">
                <dt>Ephemeral issuer public key</dt>
                <dd>{data.epoch.ephemeral_issuer_public_key}</dd>
              </div>
            </dl>
          )}
        </section>
      )}
      {view === "Identity" && (
        <section className="page card">
          <CardTitle
            title="Payment API identity"
            detail="Verified by the ledger, not this dashboard"
          />
          <div className="identityPaths">
            <article>
              <span>Normal</span>
              <h3>spiffe://phoenix.local/normal/payment-api</h3>
              <p>Issued by the primary IAM for 15 seconds.</p>
            </article>
            <article>
              <span>Recovery</span>
              <h3>
                {data.epoch
                  ? `spiffe://phoenix.local/recovery/${data.epoch.epoch_id}/payment-api`
                  : "No recovery identity"}
              </h3>
              <p>
                Bound to the active epoch, capsule, audience, and minimum
                permissions.
              </p>
            </article>
          </div>
          <button className="primary" onClick={payment}>
            Request identity and pay
          </button>
        </section>
      )}
      {view === "Audit" && (
        <section className="page card">
          <CardTitle
            title="Forensic record"
            detail={`${data.events.length} signed events`}
          />
          <button
            className="verify"
            onClick={() => mutate("verify", `${API}/api/audit/verify`)}
          >
            Verify audit chain
          </button>
          <EventList events={data.events.slice().reverse()} />
        </section>
      )}
      {view === "Attack lab" && (
        <section className="page card">
          <CardTitle
            title="Adversarial lab"
            detail="Isolated to this local project"
          />
          <p className="sectionLead">
            Every action below drives a real validation or failure path. It does
            not change a dashboard label directly.
          </p>
          <p className="support">Use Trust &amp; AI to inject signed equivocation into any live peer. For an actual process outage, run scripts/chaos-peer.ps1 against the Docker stack. These lab faults exercise real protocols; they do not exploit an operating system.</p>
          <div className="attackList">
            <Attack
              title="Withdraw primary trust"
              text="The IAM stops issuing credentials. Existing credentials fail after cryptographic expiry."
              action="compromise-iam"
              run={action}
              busy={busy}
            />
            <Attack
              title="Inject unknown peer"
              text="A new Ed25519 identity sends a signed PEER_HELLO and fails bootstrap membership."
              action="rogue-peer"
              run={action}
              busy={busy}
            />
            <Attack
              title="Replay a signed vote"
              text="A captured envelope re-enters nonce, sequence, signature, incident, and epoch validation."
              action="replay-old-vote"
              run={action}
              busy={busy}
            />
            <Attack
              title="Alter workload evidence"
              text="Payment reports a different image digest and fails known-good attestation."
              action="tamper-workload"
              run={action}
              busy={busy}
            />
            <Attack
              title="Request IAM administration"
              text="The credential permission policy evaluates iam:admin and returns deny."
              action="excess-privilege"
              run={action}
              busy={busy}
            />
            <Attack
              title="Partition peer E"
              text="Peer E stops GossipSub publication, heartbeat, witnessing, and signing."
              action="kill-peer"
              run={action}
              busy={busy}
            />
            <Attack
              title="Restore peer E"
              text="Peer E resumes mesh traffic and independently signed participation."
              action="restore-peer"
              run={action}
              busy={busy}
            />
            <Attack
              title="Burn recovery epoch"
              text="The issuer key is destroyed and the ledger rejects otherwise unexpired identities."
              action="burn-epoch"
              run={action}
              busy={busy}
            />
            <Attack
              title="Reset local demo"
              text="Restore normal trust and clear the active recovery epoch."
              action="reset"
              run={action}
              busy={busy}
            />
          </div>
        </section>
      )}
      <footer>
        <span>PhoenixMesh</span>
        <span>Provider-independent emergency machine trust</span>
      </footer>
    </main>
  );
}

function CardTitle({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="cardTitle">
      <h2>{title}</h2>
      <span>{detail}</span>
    </div>
  );
}
function EventList({ events }: { events: Event[] }) {
  return (
    <div className="eventList">
      {events.map((event) => (
        <article key={event.sequence}>
          <time>
            {new Date(event.timestamp).toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            })}
          </time>
          <span
            className={`eventDot ${event.event_type.includes("REJECT") || event.event_type.includes("BLOCK") || event.event_type.includes("COMPROM") ? "negative" : "positive"}`}
          />
          <div>
            <h3>{event.event_type.replaceAll("_", " ").toLowerCase()}</h3>
            <p>
              {event.actor} ·{" "}
              {String(
                event.payload.reason ||
                  event.payload.decision ||
                  "recorded by coordinator",
              )}
            </p>
          </div>
          <code>
            #{event.sequence} · {clipped(event.current_hash, 18)}
          </code>
        </article>
      ))}
    </div>
  );
}
function Attack({
  title,
  text,
  action,
  run,
  busy,
}: {
  title: string;
  text: string;
  action: string;
  run: (action: string) => void;
  busy: string;
}) {
  return (
    <article>
      <div>
        <h3>{title}</h3>
        <p>{text}</p>
      </div>
      <button onClick={() => run(action)} disabled={!!busy}>
        {busy === action ? "Running…" : "Run"}
      </button>
    </article>
  );
}
function Topology({ peers, links }: { peers: Peer[]; links: MeshLink[] }) {
  const points: Record<string, [number, number]> = {
    "peer-1": [50, 10],
    "peer-2": [84, 36],
    "peer-3": [70, 78],
    "peer-4": [30, 78],
    "peer-5": [16, 36],
  };
  return (
    <div className="topology">
      <svg viewBox="0 0 100 88" aria-label={`${links.length} live peer links`}>
        {links.map((link) => {
          const a = points[link.source],
            b = points[link.target];
          return a && b ? (
            <line
              key={`${link.source}-${link.target}`}
              x1={a[0]}
              y1={a[1]}
              x2={b[0]}
              y2={b[1]}
            />
          ) : null;
        })}
      </svg>
      <div className="meshCore">
        <strong>{links.length}</strong>
        <span>live links</span>
      </div>
      {peers.map((peer) => (
        <div
          key={peer.id}
          className={`peerNode ${stateTone(peer.status)}`}
          style={{
            left: `${points[peer.id][0]}%`,
            top: `${points[peer.id][1]}%`,
          }}
        >
          <i />
          <strong>{peer.id.replace("peer-", "")}</strong>
          <span>{peer.status.toLowerCase()}</span>
        </div>
      ))}
    </div>
  );
}
