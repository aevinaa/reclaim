"use client";

import { useEffect, useState } from "react";

type Evidence = { peer_id: string; verdict: string; reason: string; identity_verified: boolean; checked_at: string; latency_ms: number; proof_hash: string; statements?: unknown[] };
type Assessment = { peer_id: string; classification: string; explanation: string; recommendation: string };
export type TrustState = {
  trust_evidence?: Record<string, Evidence>;
  automation?: { enabled: boolean; selected_signers: string[]; switches: number; last_switch: string; reason: string };
  analyst?: { status: string; model: string; generated_at: string; evidence_at: string; latency_ms: number; assessments: Assessment[]; error?: string; stale?: boolean };
};

export function TrustConsole({ data, busy, mutate, api }: { data: TrustState; busy: string; mutate: (label: string, url: string) => void; api: string }) {
  const automation = data.automation;
  const analyst = data.analyst;
  const evidence = Object.values(data.trust_evidence || {}).sort((a, b) => a.peer_id.localeCompare(b.peer_id));
  return <div className="trustConsole">
    <section className="card controlBar">
      <div><p className="eyebrow">Autonomous recovery</p><h2>{automation?.enabled ? "Protection is watching." : "Manual recovery control."}</h2><p>Fresh identity proofs select three eligible signers. Proven equivocation quarantines a key and revokes any epoch it authorized.</p></div>
      <button className="primary" disabled={!!busy} onClick={() => mutate("automation", `${api}/api/autonomy/toggle`)}>{automation?.enabled ? "Pause auto recovery" : "Enable auto recovery"}</button>
      <div className="controlStats"><span>Selected signers <strong>{automation?.selected_signers?.join(" · ") || "Awaiting proofs"}</strong></span><span>Signer changes <strong>{automation?.switches || 0}</strong></span><span>Quorum rule <strong>3 of 5 · fixed</strong></span></div>
    </section>
    <section className="card">
      <div className="cardTitle"><h2>Evidence desk</h2><span>Independent challenges · every 2 seconds</span></div>
      <p className="support">Eligibility proves recent possession of a registered key. A silent host is unknown. Contradictory signatures prove key misuse; a valid signature alone cannot establish that a host is free of malware.</p>
      <div className="evidenceGrid">{evidence.map((e) => <article className={`evidenceCard ${e.verdict === "EQUIVOCATION" ? "flagged" : ""}`} key={e.peer_id}>
        <div className="evidenceHeading"><h3>{e.peer_id}</h3><span className={e.verdict === "ELIGIBLE" ? "positive" : e.verdict === "EQUIVOCATION" ? "negative" : "caution"}>{e.verdict}</span></div>
        <p>{e.reason}</p>
        <dl className="facts"><div><dt>Signature verified</dt><dd>{e.identity_verified ? "Yes · Ed25519" : "No fresh proof"}</dd></div><div><dt>Last check</dt><dd>{new Date(e.checked_at).toLocaleTimeString()}</dd></div><div><dt>Response</dt><dd>{e.latency_ms} ms</dd></div><div><dt>Assignment</dt><dd>{automation?.selected_signers?.includes(e.peer_id) ? "Selected signer" : e.verdict === "ELIGIBLE" ? "Standby signer" : "Excluded"}</dd></div></dl>
        <details><summary>Inspect signed evidence</summary><code className="proofHash">{e.proof_hash || "No accepted proof"}</code><pre>{JSON.stringify(e.statements || [], null, 2)}</pre></details>
        <button disabled={!!busy || e.verdict === "EQUIVOCATION"} onClick={() => mutate(`equivocate-${e.peer_id}`, `${api}/api/lab/equivocate/${e.peer_id}`)}>Inject signed equivocation</button>
      </article>)}</div>
      {!evidence.length && <p>Waiting for the upgraded coordinator to collect identity proofs.</p>}
    </section>
    <section className="card analystCard">
      <div className="cardTitle"><h2>Local AI analyst</h2><span>{analyst?.model || "Ollama"} · {analyst?.status || "DISABLED"}</span></div>
      <p className="support">The model reads verified evidence and recommends a response. Cryptographic policy controls eligibility and recovery. Inference runs locally and never receives private keys or credentials.</p>
      {analyst?.error && <p role="status" className="caution">{analyst.error}</p>}
      {analyst?.status === "DISABLED" && <p role="status">The analyst is turned off. Start the local demo with the analyst enabled to receive assessments.</p>}
      {analyst?.status === "WAITING" && <p role="status">Waiting for fresh peer evidence before the first analysis.</p>}
      {(analyst?.stale || analyst?.status === "STALE") && <p role="status" className="caution">Peer evidence changed. Previous assessments are out of date; a fresh analysis will follow.</p>}
      {analyst?.status === "ANALYZING" && <p role="status">Analyzing the latest change in peer evidence…</p>}
      {!!analyst?.assessments?.length && <p className="analysisTime">Evidence snapshot {new Date(analyst.evidence_at).toLocaleTimeString()} · generated {new Date(analyst.generated_at).toLocaleTimeString()} · {(analyst.latency_ms / 1000).toFixed(1)}s inference. Check the live evidence above for changes since this snapshot.</p>}
      <div className="analysisList">{analyst?.assessments?.map((a) => <article key={a.peer_id}><div><strong>{a.peer_id}</strong><span>{a.classification.replaceAll("_", " ")}</span></div><p>{a.explanation}</p><p className="support">Recommendation: {a.recommendation}</p></article>)}</div>
    </section>
  </div>;
}

type SimPeer = "ELIGIBLE" | "OFFLINE" | "QUARANTINED";
const scenarios = [
  {name: "Compromised signer", steps: [{at: 2, peer: 0, state: "QUARANTINED" as SimPeer, text: "Peer 1 signs conflicting statements. Policy quarantines its key."}, {at: 5, peer: 1, state: "OFFLINE" as SimPeer, text: "Peer 2 loses connectivity. Remaining three peers retain quorum."}, {at: 8, peer: 2, state: "OFFLINE" as SimPeer, text: "Peer 3 loses connectivity. Only two eligible signers remain: issuance stops."}, {at: 11, peer: 1, state: "ELIGIBLE" as SimPeer, text: "Peer 2 answers a fresh challenge. Quorum is restored."}]},
  {name: "Network outage", steps: [{at: 2, peer: 0, state: "OFFLINE" as SimPeer, text: "Peer 1 times out. No compromise conclusion is drawn."}, {at: 4, peer: 1, state: "OFFLINE" as SimPeer, text: "Peer 2 times out. Three standby peers are selected."}, {at: 7, peer: 0, state: "ELIGIBLE" as SimPeer, text: "Peer 1 reconnects with a fresh identity proof."}, {at: 10, peer: 1, state: "ELIGIBLE" as SimPeer, text: "Peer 2 reconnects. All five identities are eligible."}]},
];

export function Simulation() {
  const [scenario, setScenario] = useState(0);
  const [time, setTime] = useState(0);
  const [running, setRunning] = useState(false);
  useEffect(() => { if (!running) return; const timer = setInterval(() => setTime(t => Math.min(12, t + 1)), 1000); return () => clearInterval(timer); }, [running]);
  useEffect(() => { if (time >= 12) setRunning(false); }, [time]);
  const peers: SimPeer[] = Array(5).fill("ELIGIBLE");
  const events = scenarios[scenario].steps.filter(s => s.at <= time);
  events.forEach(s => { peers[s.peer] = s.state; });
  const eligible = peers.map((s, i) => s === "ELIGIBLE" ? i + 1 : 0).filter(Boolean);
  return <section className="page card simulation">
    <div className="cardTitle"><h2>Recovery simulator</h2><span>MODEL ONLY · no live requests</span></div>
    <p className="sectionLead">Explore a repeatable failure timeline before running it on live peers. This simulation predicts signer selection and quorum availability; it does not generate cryptographic evidence or call the LLM.</p>
    <div className="voteRow">{scenarios.map((s, i) => <button key={s.name} className={scenario === i ? "primary" : ""} onClick={() => {setScenario(i); setTime(0); setRunning(false);}}>{s.name}</button>)}<button onClick={() => {if (time === 12) setTime(0); setRunning(!running);}}>{running ? "Pause" : "Play scenario"}</button><button onClick={() => {setTime(0); setRunning(false);}}>Reset simulation</button></div>
    <label className="scrubber">Timeline: {time}s<input aria-label="Simulation time" type="range" min="0" max="12" value={time} onChange={e => {setTime(Number(e.target.value)); setRunning(false);}} /></label>
    <div className="simPeers">{peers.map((state, i) => <article key={i} className={state === "ELIGIBLE" ? "positive" : state === "OFFLINE" ? "caution" : "negative"}><strong>Peer {i + 1}</strong><span>{state}</span><small>{eligible.slice(0, 3).includes(i + 1) ? "Selected signer" : state === "ELIGIBLE" ? "Standby" : "Excluded"}</small></article>)}</div>
    <div className="simOutcome"><h2>{eligible.length >= 3 ? "Recovery quorum available" : "Safe mode · issuance blocked"}</h2><p>{eligible.length} eligible peers · 3 required · selected {eligible.slice(0, 3).join(", ") || "none"}</p></div>
    <ol className="simTimeline"><li>0s · Five peers possess registered keys and fresh proofs. Primary IAM is unavailable.</li>{events.map(s => <li key={s.at}>{s.at}s · {s.text}</li>)}</ol>
  </section>;
}
