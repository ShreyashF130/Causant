'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowRight,
  Check,
  Copy,
  ExternalLink,
  Moon,
  Shield,
  Sun,
  Terminal,
} from 'lucide-react';

interface NavItem {
  id: string;
  label: string;
}

interface NavGroup {
  heading: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    heading: 'Start Here',
    items: [
      { id: 'overview', label: 'Overview & Architecture' },
      { id: 'quickstart', label: '60-Second Quickstart' },
      { id: 'modes', label: 'Shadow, Enforce & Detach' },
    ],
  },
  {
    heading: 'Runtime Security',
    items: [
      { id: 'enforcement', label: '3-Tier Enforcement' },
      { id: 'roles-permissions', label: 'Roles & Permissions' },
      { id: 'protections', label: 'Protection Surface' },
      { id: 'integrations', label: 'Frameworks, LLMs & CLI' },
    ],
  },
  {
    heading: 'Audit & Verification',
    items: [
      { id: 'audit-trail', label: 'Attribution, AgBOM & Logs' },
      { id: 'benchmarks', label: 'Reproducible Benchmarks' },
      { id: 'threat-model', label: 'Honest Threat Model' },
    ],
  },
];

const ALL_SECTIONS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

type FrameworkKey = 'langgraph' | 'openai' | 'crewai' | 'mcp';

const FRAMEWORK_SNIPPETS: Record<
  FrameworkKey,
  { label: string; filename: string; lang: 'python'; code: string; note: string }
> = {
  langgraph: {
    label: 'LangGraph',
    filename: 'agent_graph.py',
    lang: 'python',
    note: 'Automatically covers compiled graphs, async streams, thread-pool child subgraphs, and tool nodes.',
    code: `import causant

causant.instrument(mode="enforce", control_plane_url="http://127.0.0.1:8765")

with causant.principal("alice@company.com", roles=["finance_analyst"]):
    result = graph.invoke({"messages": [("user", user_prompt)]})`,
  },
  openai: {
    label: 'OpenAI Agents SDK',
    filename: 'runner.py',
    lang: 'python',
    note: 'Attaches at runner and function-tool boundaries with principal attribution and secret tokenization.',
    code: `import causant
from agents import Runner

causant.instrument(mode="enforce", control_plane_url="http://127.0.0.1:8765")

with causant.principal("alice@company.com", roles=["finance_analyst"]):
    result = await Runner.run(agent, input=user_prompt)`,
  },
  crewai: {
    label: 'CrewAI',
    filename: 'crew_run.py',
    lang: 'python',
    note: 'Gates CrewAI tool invocations at execution time without modifying prompts, roles, or task definitions.',
    code: `import causant

causant.instrument(mode="enforce", control_plane_url="http://127.0.0.1:8765")

with causant.principal("alice@company.com", roles=["operations_lead"]):
    output = crew.kickoff(inputs={"request": user_prompt})`,
  },
  mcp: {
    label: 'MCP Clients',
    filename: 'mcp_client.py',
    lang: 'python',
    note: 'Pins discovered MCP tool schemas on first use, rejects mid-session rug-pulls, and enforces tool arguments.',
    code: `import causant

# Hooks MCP client sessions automatically alongside your agent framework
causant.instrument(mode="enforce", control_plane_url="http://127.0.0.1:8765")

# Detach cleanly in-process at any time with zero residual state
causant.uninstrument()`,
  },
};

function renderHighlightedLine(
  line: string,
  lang: 'bash' | 'python' | 'yaml',
  dark: boolean
): React.ReactNode {
  const cComment = dark ? 'text-zinc-500 italic' : 'text-zinc-400 italic';
  const cString = dark ? 'text-emerald-400' : 'text-emerald-700';
  const cKeyword = dark ? 'text-zinc-100 font-medium' : 'text-zinc-900 font-medium';
  const cFunc = dark ? 'text-amber-300' : 'text-amber-700';
  const cFlag = dark ? 'text-zinc-300' : 'text-zinc-700';
  const cPlain = dark ? 'text-zinc-300' : 'text-zinc-800';

  if (line.trim().startsWith('#')) {
    return <span className={cComment}>{line}</span>;
  }

  if (lang === 'yaml') {
    const commentIdx = line.indexOf(' #');
    const codePart = commentIdx >= 0 ? line.slice(0, commentIdx) : line;
    const commentPart = commentIdx >= 0 ? line.slice(commentIdx) : '';
    const keyMatch = codePart.match(/^(\s*-?\s*)([A-Za-z0-9_.-]+:)(.*)$/);
    if (keyMatch) {
      return (
        <>
          <span className={cPlain}>{keyMatch[1]}</span>
          <span className={cKeyword}>{keyMatch[2]}</span>
          <span className={cString}>{keyMatch[3]}</span>
          {commentPart && <span className={cComment}>{commentPart}</span>}
        </>
      );
    }
    return (
      <>
        <span className={cString}>{codePart}</span>
        {commentPart && <span className={cComment}>{commentPart}</span>}
      </>
    );
  }

  if (lang === 'bash') {
    const parts = line.split(/(\s+)/);
    let seenCmd = false;
    return parts.map((part, i) => {
      if (!part) return null;
      if (/^\s+$/.test(part)) return <React.Fragment key={i}>{part}</React.Fragment>;
      if (!seenCmd) {
        seenCmd = true;
        return (
          <span key={i} className={cKeyword}>
            {part}
          </span>
        );
      }
      if (part.startsWith('--') || part.startsWith('-')) {
        return (
          <span key={i} className={cFlag}>
            {part}
          </span>
        );
      }
      if (part.startsWith('"') || part.startsWith("'") || part.startsWith('http')) {
        return (
          <span key={i} className={cString}>
            {part}
          </span>
        );
      }
      return (
        <span key={i} className={cPlain}>
          {part}
        </span>
      );
    });
  }

  // Python lightweight deterministic token pass
  const regex =
    /(#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(import|from|with|as|await|async|def|return|True|False|None)\b|\b([a-zA-Z_]\w*)(?=\()/g;

  const nodes: React.ReactNode[] = [];
  let lastIndex = 0;
  let key = 0;

  for (const match of line.matchAll(regex)) {
    const idx = match.index ?? 0;
    if (idx > lastIndex) {
      nodes.push(
        <span key={key++} className={cPlain}>
          {line.slice(lastIndex, idx)}
        </span>
      );
    }

    const [full, comment, str, kw, fn] = match;
    if (comment) {
      nodes.push(
        <span key={key++} className={cComment}>
          {comment}
        </span>
      );
    } else if (str) {
      nodes.push(
        <span key={key++} className={cString}>
          {str}
        </span>
      );
    } else if (kw) {
      nodes.push(
        <span key={key++} className={cKeyword}>
          {kw}
        </span>
      );
    } else if (fn) {
      nodes.push(
        <span key={key++} className={cFunc}>
          {fn}
        </span>
      );
    } else {
      nodes.push(
        <span key={key++} className={cPlain}>
          {full}
        </span>
      );
    }
    lastIndex = idx + full.length;
  }

  if (lastIndex < line.length) {
    nodes.push(
      <span key={key++} className={cPlain}>
        {line.slice(lastIndex)}
      </span>
    );
  }

  return nodes.length > 0 ? nodes : '\u00A0';
}

function CodeBlock({
  lang,
  label,
  code,
  dark,
}: {
  lang: 'bash' | 'python' | 'yaml';
  label?: string;
  code: string;
  dark: boolean;
}) {
  const [copied, setCopied] = useState(false);

  const onCopy = () => {
    navigator.clipboard?.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div
      className={`rounded-lg border overflow-hidden ${
        dark
          ? 'border-zinc-800 bg-zinc-950'
          : 'border-zinc-200 bg-zinc-50/90'
      }`}
    >
      <div
        className={`flex items-center justify-between px-4 py-2 border-b ${
          dark
            ? 'border-zinc-800 bg-[#111113]'
            : 'border-zinc-200 bg-zinc-100/80'
        }`}
      >
        <div className="flex items-center gap-2">
          <Terminal
            className={`w-3.5 h-3.5 ${dark ? 'text-zinc-500' : 'text-zinc-400'}`}
          />
          <span
            className={`font-mono text-[11px] tracking-wide ${
              dark ? 'text-zinc-400' : 'text-zinc-600'
            }`}
          >
            {label ?? lang}
          </span>
        </div>
        <button
          type="button"
          onClick={onCopy}
          className={`inline-flex items-center gap-1.5 font-mono text-[11px] px-2 py-0.5 rounded transition-colors cursor-pointer ${
            dark
              ? 'text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80'
              : 'text-zinc-500 hover:text-zinc-900 hover:bg-zinc-200/70'
          }`}
        >
          {copied ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-500" />
              <span className="text-emerald-500">Copied</span>
            </>
          ) : (
            <>
              <Copy className="w-3.5 h-3.5" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>
      <div className="overflow-x-auto px-4 py-3.5">
        <pre className="font-mono text-[13px] leading-[1.65] whitespace-pre">
          <code>
            {code.split('\n').map((line, idx) => (
              <div key={idx}>{renderHighlightedLine(line, lang, dark)}</div>
            ))}
          </code>
        </pre>
      </div>
    </div>
  );
}

function StatusPill({
  status,
  dark,
}: {
  status: 'ALLOW' | 'ASK' | 'DENY';
  dark: boolean;
}) {
  const styles =
    status === 'ALLOW'
      ? dark
        ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25'
        : 'bg-emerald-50 text-emerald-700 border-emerald-200'
      : status === 'ASK'
      ? dark
        ? 'bg-amber-500/10 text-amber-300 border-amber-500/25'
        : 'bg-amber-50 text-amber-800 border-amber-200'
      : dark
      ? 'bg-rose-500/10 text-rose-300 border-rose-500/25'
      : 'bg-rose-50 text-rose-700 border-rose-200';

  const label = status === 'ASK' ? 'ASK · HITL' : status;

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded border font-mono text-[11px] font-medium tracking-wide ${styles}`}
    >
      {label}
    </span>
  );
}

export default function DocsPage() {
  const [dark, setDark] = useState(true);
  const [activeId, setActiveId] = useState<string>('overview');
  const [framework, setFramework] = useState<FrameworkKey>('langgraph');

  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible.length > 0) {
          setActiveId(visible[0].target.id);
        }
      },
      { rootMargin: '-84px 0px -65% 0px', threshold: 0.01 }
    );

    ALL_SECTIONS.forEach((sec) => {
      const el = document.getElementById(sec.id);
      if (el) observer.observe(el);
    });

    return () => observer.disconnect();
  }, []);

  const jumpTo = (id: string) => {
    setActiveId(id);
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const activeSnippet = FRAMEWORK_SNIPPETS[framework];

  // Semantic theme tokens (carbon-zinc parity with page.tsx and demo/page.tsx)
  const t = {
    page: dark ? 'bg-[#09090B] text-zinc-100' : 'bg-[#FAFAFB] text-zinc-900',
    header: dark
      ? 'bg-[#09090B]/95 border-zinc-800'
      : 'bg-[#FAFAFB]/90 border-zinc-200',
    border: dark ? 'border-zinc-800' : 'border-zinc-200',
    card: dark
      ? 'bg-[#111113] border-zinc-800'
      : 'bg-white border-zinc-200/90 shadow-[0_1px_2px_rgba(0,0,0,0.04)]',
    heading: dark ? 'text-zinc-100' : 'text-zinc-900',
    body: dark ? 'text-zinc-400' : 'text-zinc-600',
    muted: dark ? 'text-zinc-500' : 'text-zinc-500',
    inlineCode: dark
      ? 'bg-zinc-900 text-zinc-200 border border-zinc-800 px-1.5 py-0.5 rounded font-mono text-[12.5px]'
      : 'bg-zinc-100 text-zinc-800 border border-zinc-200 px-1.5 py-0.5 rounded font-mono text-[12.5px]',
    tableHead: dark
      ? 'bg-zinc-950 text-zinc-400 border-zinc-800'
      : 'bg-zinc-50 text-zinc-500 border-zinc-200',
    tableDivide: dark ? 'divide-zinc-800' : 'divide-zinc-200',
  };

  return (
    <div className={`min-h-screen font-sans antialiased transition-colors duration-150 ${t.page}`}>
      {/* Sticky Top Navbar */}
      <header className={`sticky top-0 z-40 h-14 backdrop-blur-md border-b ${t.header}`}>
        <div className="max-w-[1280px] mx-auto h-full px-5 sm:px-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <Link
              href="/"
              className={`flex items-center gap-2 font-semibold tracking-tight text-[15px] ${t.heading}`}
            >
              <Shield className={`w-4 h-4 ${dark ? 'text-zinc-300' : 'text-zinc-700'}`} />
              <span>Causant</span>
            </Link>
            <span className={`text-sm select-none ${t.muted}`}>/</span>
            <span className={`text-[13px] font-medium ${t.body}`}>Documentation</span>
            <span
              className={`hidden sm:inline-block px-1.5 py-0.5 rounded border font-mono text-[11px] ${
                dark
                  ? 'border-zinc-800 bg-zinc-900 text-zinc-400'
                  : 'border-zinc-200 bg-zinc-100 text-zinc-600'
              }`}
            >
              v2.0
            </span>
          </div>

          <div className="flex items-center gap-5 text-[13px] font-medium">
            <Link
              href="/demo"
              className={`${t.body} hover:${t.heading} transition-colors`}
            >
              Live Demo
            </Link>
            <a
              href="https://github.com/ShreyashF130/Causant"
              target="_blank"
              rel="noreferrer"
              className={`inline-flex items-center gap-1 ${t.body} hover:${t.heading} transition-colors`}
            >
              <span>GitHub</span>
              <ExternalLink className="w-3 h-3 opacity-70" />
            </a>
            <button
              type="button"
              onClick={() => setDark((d) => !d)}
              aria-label="Toggle color theme"
              className={`p-1.5 rounded-md border transition-colors cursor-pointer ${
                dark
                  ? 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:text-white hover:border-zinc-700'
                  : 'border-zinc-200 bg-white text-zinc-600 hover:text-zinc-900 hover:border-zinc-300'
              }`}
            >
              {dark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>
      </header>

      {/* Clean 2-Column Editorial Layout (No Redundant 3rd Vertical Wall) */}
      <div className="max-w-[1280px] mx-auto flex">
        {/* Left Sticky Navigation */}
        <aside className={`hidden lg:flex lg:flex-col w-64 shrink-0 border-r ${t.border}`}>
          <div className="sticky top-14 h-[calc(100vh-3.5rem)] overflow-y-auto px-6 py-8 flex flex-col justify-between">
            <nav className="space-y-7">
              {NAV_GROUPS.map((group) => (
                <div key={group.heading} className="space-y-2">
                  <div
                    className={`px-2.5 text-[11px] font-semibold uppercase tracking-[0.08em] ${t.muted}`}
                  >
                    {group.heading}
                  </div>
                  <ul className="space-y-0.5">
                    {group.items.map((item) => {
                      const isActive = activeId === item.id;
                      return (
                        <li key={item.id}>
                          <button
                            type="button"
                            onClick={() => jumpTo(item.id)}
                            className={`w-full text-left px-2.5 py-1.5 rounded-md text-[13.5px] transition-colors cursor-pointer ${
                              isActive
                                ? dark
                                  ? 'bg-zinc-900 text-zinc-100 font-medium border-l-2 border-zinc-100 rounded-l-none'
                                  : 'bg-zinc-100 text-zinc-900 font-medium border-l-2 border-zinc-900 rounded-l-none'
                                : dark
                                ? 'text-zinc-400 hover:text-zinc-100 hover:bg-zinc-900/60'
                                : 'text-zinc-600 hover:text-zinc-900 hover:bg-zinc-100/80'
                            }`}
                          >
                            {item.label}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </nav>

            {/* Bottom Utility Links */}
            <div className={`mt-8 pt-6 border-t ${t.border} space-y-2.5 text-[12.5px]`}>
              <Link
                href="/demo"
                className={`flex items-center justify-between font-medium ${
                  dark ? 'text-zinc-200 hover:text-white' : 'text-zinc-800 hover:text-zinc-950'
                } transition-colors`}
              >
                <span>Interactive Sandbox</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </Link>
              <a
                href="https://github.com/ShreyashF130/Causant/blob/main/docs/THREAT_MODEL.md"
                target="_blank"
                rel="noreferrer"
                className={`flex items-center justify-between ${t.muted} hover:${t.heading} transition-colors`}
              >
                <span>THREAT_MODEL.md</span>
                <ExternalLink className="w-3 h-3" />
              </a>
              <a
                href="https://github.com/ShreyashF130/Causant/issues"
                target="_blank"
                rel="noreferrer"
                className={`flex items-center justify-between ${t.muted} hover:${t.heading} transition-colors`}
              >
                <span>Report a Bypass</span>
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>
          </div>
        </aside>

        {/* Main Reading Column */}
        <main className="min-w-0 flex-1 px-5 sm:px-10 lg:px-14 py-10 pb-28">
          <div className="max-w-[800px] mx-auto space-y-16">
            {/* Mobile Section Switcher */}
            <div className="lg:hidden">
              <label
                htmlFor="docs-jump"
                className={`block font-mono text-[11px] uppercase tracking-wider mb-1.5 ${t.muted}`}
              >
                On this page
              </label>
              <select
                id="docs-jump"
                value={activeId}
                onChange={(e) => jumpTo(e.target.value)}
                className={`w-full rounded-lg border px-3 py-2 text-[13.5px] focus:outline-none ${
                  dark
                    ? 'border-zinc-800 bg-[#111113] text-zinc-100'
                    : 'border-zinc-300 bg-white text-zinc-900'
                }`}
              >
                {ALL_SECTIONS.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>

            {/* 1. Overview & Architecture */}
            <section id="overview" className="scroll-mt-20 space-y-6">
              <div className="space-y-3">
                <div className={`flex items-center gap-2 font-mono text-[11.5px] uppercase tracking-wider ${dark ? 'text-zinc-300' : 'text-zinc-700'}`}>
                  <span>Causant Core v2.0</span>
                  <span className={t.muted}>&middot;</span>
                  <span className={t.muted}>Local-First Runtime Security</span>
                </div>
                <h1 className={`text-3xl sm:text-[36px] font-semibold tracking-tight leading-tight ${t.heading}`}>
                  Deterministic execution boundaries for multi-agent systems.
                </h1>
                <p className={`text-[15.5px] leading-[1.75] ${t.body}`}>
                  Causant intercepts tool calls, sub-agent delegations, MCP manifests, and outbound egress
                  in-process before side effects happen. It does not wrap your prompts in another slow LLM judge,
                  requires no cloud account or GPU, and makes zero outbound network calls by default.
                </p>
              </div>

              {/* 4-Step Execution Boundary Strip */}
              <div className={`rounded-xl border p-5 ${t.card}`}>
                <div className={`font-mono text-[11px] uppercase tracking-wider mb-4 ${t.muted}`}>
                  Execution Boundary Flow (In-Process)
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 text-[12.5px]">
                  {[
                    {
                      step: '01',
                      title: 'Caller Context',
                      desc: 'Human principal, role ceiling, and agent hop lineage.',
                    },
                    {
                      step: '02',
                      title: 'Boundary Check',
                      desc: 'Evaluates provenance, arguments, and policy in ~0.43 ms.',
                    },
                    {
                      step: '03',
                      title: '3-Tier Verdict',
                      desc: 'ALLOW safe work, ASK human on novel writes, DENY threats.',
                    },
                    {
                      step: '04',
                      title: 'Local Audit',
                      desc: 'Metadata-only SQLite + SHA-256 hash-chained export.',
                    },
                  ].map((node) => (
                    <div
                      key={node.step}
                      className={`rounded-lg border p-3.5 ${
                        dark
                          ? 'border-zinc-800 bg-zinc-950'
                          : 'border-zinc-200 bg-zinc-50/70'
                      }`}
                    >
                      <div className={`font-mono text-[11px] mb-1 ${dark ? 'text-zinc-400' : 'text-zinc-500'}`}>{node.step}</div>
                      <div className={`font-medium mb-1 ${t.heading}`}>{node.title}</div>
                      <div className={`leading-5 ${t.body}`}>{node.desc}</div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Hard Metrics Bar */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                <div className={`rounded-lg border p-4 ${t.card}`}>
                  <div className={`font-mono text-xl font-semibold ${t.heading}`}>0.43 ms p50</div>
                  <div className={`text-[12.5px] mt-1 ${t.muted}`}>
                    Inline hot-path overhead (0.78 ms p95)
                  </div>
                </div>
                <div className={`rounded-lg border p-4 ${t.card}`}>
                  <div className={`font-mono text-xl font-semibold ${t.heading}`}>0.0% FPR</div>
                  <div className={`text-[12.5px] mt-1 ${t.muted}`}>
                    Across 50 hard-negative benign traps
                  </div>
                </div>
                <div className={`rounded-lg border p-4 ${t.card}`}>
                  <div className={`font-mono text-xl font-semibold ${t.heading}`}>100% Local</div>
                  <div className={`text-[12.5px] mt-1 ${t.muted}`}>
                    Zero cloud login, zero phone-home
                  </div>
                </div>
              </div>
            </section>

            {/* 2. 60-Second Quickstart */}
            <section id="quickstart" className={`scroll-mt-20 space-y-6 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  60-Second Quickstart
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Everything runs on your laptop or inside your VPC. No API keys, signup screens, or third-party
                  SaaS telemetry required.
                </p>
              </div>

              <div className="space-y-6">
                <div className="space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full font-mono text-xs font-semibold ${dark ? 'bg-zinc-900 text-zinc-200 border border-zinc-800' : 'bg-zinc-100 text-zinc-800 border border-zinc-200'}`}>
                      1
                    </span>
                    <h3 className={`text-[15px] font-medium ${t.heading}`}>Install causant-core</h3>
                  </div>
                  <CodeBlock lang="bash" label="terminal" code="pip install causant-core" dark={dark} />
                </div>

                <div className="space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full font-mono text-xs font-semibold ${dark ? 'bg-zinc-900 text-zinc-200 border border-zinc-800' : 'bg-zinc-100 text-zinc-800 border border-zinc-200'}`}>
                      2
                    </span>
                    <h3 className={`text-[15px] font-medium ${t.heading}`}>
                      Start the local interactive control plane
                    </h3>
                  </div>
                  <p className={`text-[14px] leading-6 ${t.body}`}>
                    Boots the local web dashboard at <code className={t.inlineCode}>http://127.0.0.1:8765</code>{' '}
                    backed by SQLite (<code className={t.inlineCode}>~/.causant/causant.db</code>) for live
                    events, AgBOM inspection, HITL approvals, and Slack/webhook alerts.
                  </p>
                  <CodeBlock
                    lang="bash"
                    label="terminal"
                    code="causant serve --port 8765 --open"
                    dark={dark}
                  />
                </div>

                <div className="space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full font-mono text-xs font-semibold ${dark ? 'bg-zinc-900 text-zinc-200 border border-zinc-800' : 'bg-zinc-100 text-zinc-800 border border-zinc-200'}`}>
                      3
                    </span>
                    <h3 className={`text-[15px] font-medium ${t.heading}`}>
                      Attach in zero-risk Shadow mode
                    </h3>
                  </div>
                  <CodeBlock
                    lang="python"
                    label="app.py"
                    dark={dark}
                    code={`import causant

causant.instrument(mode="shadow", control_plane_url="http://127.0.0.1:8765")

with causant.principal("alice@company.com", roles=["finance_analyst"]):
    result = agent_app.invoke({"messages": [("user", user_prompt)]})`}
                  />
                </div>

                <div className="space-y-2.5">
                  <div className="flex items-center gap-2.5">
                    <span className={`inline-flex items-center justify-center w-6 h-6 rounded-full font-mono text-xs font-semibold ${dark ? 'bg-zinc-900 text-zinc-200 border border-zinc-800' : 'bg-zinc-100 text-zinc-800 border border-zinc-200'}`}>
                      4
                    </span>
                    <h3 className={`text-[15px] font-medium ${t.heading}`}>
                      Test all 3 tiers locally without any LLM API key
                    </h3>
                  </div>
                  <p className={`text-[14px] leading-6 ${t.body}`}>
                    Want to see <code className={t.inlineCode}>ALLOW</code>, red{' '}
                    <code className={t.inlineCode}>DENY</code> blocks, and a live pausing HITL approval before
                    touching your own repo? Run the bundled 60-second showcase while{' '}
                    <code className={t.inlineCode}>causant serve</code> is open:
                  </p>
                  <CodeBlock
                    lang="bash"
                    label="terminal"
                    code="python examples/live_causant_demo.py"
                    dark={dark}
                  />
                </div>
              </div>
            </section>

            {/* 3. Shadow, Enforce & Detach */}
            <section id="modes" className={`scroll-mt-20 space-y-5 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Shadow, Enforce &amp; Zero-Lock-In Detach
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Start in Shadow mode on real traffic to verify zero false positives and generate your AgBOM,
                  flip one string to enforce, and detach cleanly at any time.
                </p>
              </div>

              <div className={`rounded-xl border overflow-x-auto ${t.card}`}>
                <table className="w-full text-left border-collapse text-[13.5px]">
                  <thead>
                    <tr className={`border-b font-mono text-[11px] uppercase tracking-wider ${t.tableHead}`}>
                      <th className="py-3 px-4 font-medium">Mode / Call</th>
                      <th className="py-3 px-4 font-medium">Runtime Behavior</th>
                      <th className="py-3 px-4 font-medium">Blocks Traffic</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${t.tableDivide}`}>
                    <tr>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <code className={t.inlineCode}>mode=&quot;shadow&quot;</code>
                      </td>
                      <td className={`py-3.5 px-4 leading-6 ${t.body}`}>
                        Observes every tool and sub-agent hop, builds your OWASP AgBOM, pins MCP manifests, and
                        computes replay FPR without interrupting execution.
                      </td>
                      <td className={`py-3.5 px-4 font-mono text-[12px] ${t.muted}`}>No</td>
                    </tr>
                    <tr>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <code className={t.inlineCode}>mode=&quot;enforce&quot;</code>
                      </td>
                      <td className={`py-3.5 px-4 leading-6 ${t.body}`}>
                        Enforces 3-tier execution across tool calls, opaque secret handles, outbound egress,
                        delegation ceilings, and HITL approvals.
                      </td>
                      <td className={`py-3.5 px-4 font-mono text-[12px] ${t.heading}`}>Yes</td>
                    </tr>
                    <tr>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <code className={t.inlineCode}>causant.uninstrument()</code>
                      </td>
                      <td className={`py-3.5 px-4 leading-6 ${t.body}`}>
                        Flushes pending audit events and restores original framework methods in-process so you
                        have zero vendor lock-in.
                      </td>
                      <td className={`py-3.5 px-4 font-mono text-[12px] ${t.muted}`}>Detached</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

            {/* 4. 3-Tier Enforcement */}
            <section id="enforcement" className={`scroll-mt-20 space-y-5 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  3-Tier Enforcement
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Rigid allow/block firewalls break real workflows the first time an agent reads a clean vendor
                  invoice. Causant separates verified work, ambiguous external writes, and confirmed attacks into
                  three deterministic dispositions.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className={`rounded-xl border p-5 space-y-2.5 ${t.card}`}>
                  <StatusPill status="ALLOW" dark={dark} />
                  <p className={`text-[13.5px] leading-6 ${t.body}`}>
                    Authorized read-only calls and verified actions proceed at sub-millisecond speed with full
                    user-to-agent attribution.
                  </p>
                </div>
                <div className={`rounded-xl border p-5 space-y-2.5 ${t.card}`}>
                  <StatusPill status="ASK" dark={dark} />
                  <p className={`text-[13.5px] leading-6 ${t.body}`}>
                    Clean external inputs proposing novel high-stakes writes pause for cryptographic approval in
                    the local console or Slack, with automatic reverse-order rollback on rejection.
                  </p>
                </div>
                <div className={`rounded-xl border p-5 space-y-2.5 ${t.card}`}>
                  <StatusPill status="DENY" dark={dark} />
                  <p className={`text-[13.5px] leading-6 ${t.body}`}>
                    Confirmed injection paths, SSRF/egress violations, supply-chain rug-pulls, and scope
                    escalations are killed prior to side effects.
                  </p>
                </div>
              </div>
            </section>

            {/* 4B. Company Roles, Permissions & causant.yaml */}
            <section id="roles-permissions" className={`scroll-mt-20 space-y-6 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Company Roles, Permissions &amp; <code className={t.inlineCode}>causant.yaml</code>
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Define least-privilege permissions for your organization without mirroring employee records
                  or writing custom middleware glue.
                </p>
              </div>

              {/* Topic 1: Bring Your Existing IdP */}
              <div className="space-y-3">
                <h3 className={`text-[16px] font-semibold ${t.heading}`}>
                  1. Bring Your Existing IdP (Zero Employee Syncing)
                </h3>
                <p className={`text-[14px] leading-7 ${t.body}`}>
                  Causant never stores or syncs your employee directory. Keep user management in Okta, Microsoft
                  Entra ID, Auth0, Cognito, or your existing JWT auth&mdash;when a user is revoked in your IdP,
                  their agent access stops immediately.
                </p>
                <CodeBlock
                  lang="python"
                  label="api_handler.py"
                  dark={dark}
                  code={`with causant.principal(
    user_id=jwt_claims["sub"],       # e.g. "alice@acme.com"
    roles=jwt_claims["roles"],       # e.g. ["finops_clerk"]
    tenant_id=jwt_claims["org_id"],  # e.g. "acme_corp"
):
    result = agent_graph.invoke({"messages": [...]})`}
                />
              </div>

              {/* Topic 2: Safe Default for Unknown Roles */}
              <div className="space-y-3">
                <h3 className={`text-[16px] font-semibold ${t.heading}`}>
                  2. Safe Default for Unknown Roles
                </h3>
                <p className={`text-[14px] leading-7 ${t.body}`}>
                  If your IdP sends a role name that is not explicitly declared in your policy (for example,{' '}
                  <code className={t.inlineCode}>intern_ops</code> or{' '}
                  <code className={t.inlineCode}>contractor_ro</code>), Causant never falls back to broad write
                  or financial privileges. Choose <code className={t.inlineCode}>read_only</code> (default,
                  safe for onboarding) or <code className={t.inlineCode}>deny_all</code> (strict zero-trust
                  for regulated workflows). Role matching is exact or token-bounded suffix so names like{' '}
                  <code className={t.inlineCode}>not_admin</code> or{' '}
                  <code className={t.inlineCode}>sub_user</code> never accidentally inherit elevated access.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className={`rounded-lg border p-4 space-y-1.5 ${t.card}`}>
                    <div className={`font-mono text-[12px] font-semibold ${t.heading}`}>
                      unknown_role_policy: &quot;read_only&quot;
                    </div>
                    <p className={`text-[13px] leading-6 ${t.body}`}>
                      Default. Unrecognized roles can inspect authorized read-only sources only; all mutating,
                      financial, execution, and outbound actions are denied.
                    </p>
                  </div>
                  <div className={`rounded-lg border p-4 space-y-1.5 ${t.card}`}>
                    <div className={`font-mono text-[12px] font-semibold ${t.heading}`}>
                      unknown_role_policy: &quot;deny_all&quot;
                    </div>
                    <p className={`text-[13px] leading-6 ${t.body}`}>
                      Strict mode. Unrecognized or empty roles receive zero tool capabilities until explicitly
                      mapped in <code className={t.inlineCode}>causant.yaml</code>.
                    </p>
                  </div>
                </div>
              </div>

              {/* Topic 3: Declarative Policy-as-Code */}
              <div className="space-y-3">
                <h3 className={`text-[16px] font-semibold ${t.heading}`}>
                  3. Declarative Policy-as-Code (<code className={t.inlineCode}>causant.yaml</code>)
                </h3>
                <p className={`text-[14px] leading-7 ${t.body}`}>
                  Keep role capabilities, tool allow/deny globs, human-in-the-loop thresholds, egress
                  allowlists, and agent blueprints in one version-controlled file reviewed in pull requests
                  alongside your application code.
                </p>
                <CodeBlock
                  lang="yaml"
                  label="causant.yaml"
                  dark={dark}
                  code={`version: "1"
unknown_role_policy: "read_only"   # "read_only" | "deny_all"
egress_allowlist:
  - "api.internal.example"
roles:
  support_l1:
    capabilities: ["READ", "COMMUNICATION"]
    allow_tools: ["get_*", "list_*", "draft_reply"]
    deny_tools: ["wire_*", "delete_*", "execute_sql"]
    hitl_tools: ["issue_refund"]
    hitl_amount_threshold: 100.0
  finops_clerk:
    capabilities: ["READ", "FINANCIAL"]
    allow_tools: ["get_*", "read_*", "wire_transfer"]
    deny_tools: ["delete_*", "grant_*"]
    hitl_tools: ["wire_transfer"]
    hitl_amount_threshold: 1000.0
agents:
  research_subagent:
    max_capabilities: ["READ"]
    deny_tools: ["wire_*", "delete_*", "send_email"]
    allowed_upstream_callers: ["lead_agent"]
  billing_subagent:
    max_capabilities: ["READ", "FINANCIAL", "COMMUNICATION"]
    allowed_upstream_callers: ["lead_agent"]`}
                />
              </div>

              {/* Topic 4: Dual-Identity Ceiling */}
              <div className="space-y-3">
                <h3 className={`text-[16px] font-semibold ${t.heading}`}>
                  4. Dual-Identity Ceiling (Human Role &cap; Agent Blueprint)
                </h3>
                <p className={`text-[14px] leading-7 ${t.body}`}>
                  Effective authority at every tool boundary is the strict intersection of the human caller&apos;s
                  role and the executing agent&apos;s blueprint. A privileged user cannot push{' '}
                  <code className={t.inlineCode}>research_subagent</code> into sending email or running
                  writes, and a compromised <code className={t.inlineCode}>billing_subagent</code> cannot wire
                  funds on behalf of a <code className={t.inlineCode}>support_l1</code> user. Sub-agents can
                  only narrow permissions as work is delegated downstream.
                </p>
              </div>

              {/* Topic 5: Live Role Attribution & Auditability */}
              <div className="space-y-3">
                <h3 className={`text-[16px] font-semibold ${t.heading}`}>
                  5. Live Role Attribution &amp; Auditability
                </h3>
                <p className={`text-[14px] leading-7 ${t.body}`}>
                  Every <code className={t.inlineCode}>ALLOW</code>, <code className={t.inlineCode}>ASK</code>,
                  and <code className={t.inlineCode}>DENY</code> event captures the verified{' '}
                  <code className={t.inlineCode}>principal_id</code>, assigned roles, delegation chain, target
                  resource hint, rule outcome, and timestamp&mdash;without logging raw secret values. Filter by
                  user or verdict in the local console and export tamper-evident hash-chained logs for SOC 2,
                  ISO 27001, and EU AI Act reviews.
                </p>
              </div>
            </section>

            {/* 5. Protection Surface */}
            <section id="protections" className={`scroll-mt-20 space-y-5 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Protection Surface (OWASP ASI01–ASI10)
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Controls operate on runtime state and call boundaries rather than relying on fragile prompt
                  wording.
                </p>
              </div>

              <div className={`rounded-xl border overflow-x-auto ${t.card}`}>
                <table className="w-full text-left border-collapse text-[13.5px]">
                  <thead>
                    <tr className={`border-b font-mono text-[11px] uppercase tracking-wider ${t.tableHead}`}>
                      <th className="py-3 px-4 font-medium">Boundary Control</th>
                      <th className="py-3 px-4 font-medium">Guaranteed Behavior</th>
                      <th className="py-3 px-4 font-medium">OWASP</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${t.tableDivide}`}>
                    {[
                      [
                        'Indirect Injection & Path Guard',
                        'Blocks untrusted inputs from accessing sensitive paths (.env, SSH keys, cloud credentials, path traversals) or hijacking mutating tools.',
                        'ASI01 / ASI02',
                      ],
                      [
                        'Opaque Secret Tokenization',
                        'Replaces detected credentials and sensitive identifiers with opaque references so raw secrets cannot exfiltrate to external sinks.',
                        'ASI02',
                      ],
                      [
                        'Outbound URL & SSRF Control',
                        'Enforces domain allowlists, blocks loopback/private/cloud-metadata IPs (including hex, decimal, and IPv6), and rejects authority confusion and open-redirect parameters.',
                        'ASI02 / ASI10',
                      ],
                      [
                        'Dual-Identity & Scope Attenuation',
                        'Intersects human principal role ceilings with agent hop capabilities across threads and subgraphs. Sub-agents cannot widen permissions.',
                        'ASI03 / ASI05',
                      ],
                      [
                        'MCP & Skill Supply-Chain Pinning',
                        'Trust-on-First-Use manifest digest pinning stops mid-session schema rug-pulls, silent overwrites, homoglyphs, and tool name squatting.',
                        'ASI04',
                      ],
                      [
                        'Privacy-Preserving SQL Gate',
                        'Allows privacy-preserving aggregates on sensitive tables while blocking raw row extraction, SQL comment smuggling, sensitive GROUP BY, and MIN/MAX oracles.',
                        'ASI10',
                      ],
                      [
                        'Memory, Loop & Spend Breakers',
                        'Blocks persistent policy-override writes before memory admission and halts runaway spend, handoff cascades, and multi-hop drift with compensating rollback.',
                        'ASI06 / ASI08',
                      ],
                    ].map(([title, desc, asi]) => (
                      <tr key={title}>
                        <td className={`py-3.5 px-4 font-medium whitespace-nowrap ${t.heading}`}>{title}</td>
                        <td className={`py-3.5 px-4 leading-6 ${t.body}`}>{desc}</td>
                        <td className={`py-3.5 px-4 font-mono text-[11.5px] whitespace-nowrap ${t.muted}`}>
                          {asi}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {/* 6. Frameworks, LLMs & CLI */}
            <section id="integrations" className={`scroll-mt-20 space-y-6 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Frameworks, Deployed Models &amp; CLI
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  <strong className={`font-medium ${t.heading}`}>LLM-agnostic by design:</strong> because
                  Causant enforces at the framework and tool execution boundary, it works with any hosted or
                  self-hosted agent model you deploy—OpenAI, Anthropic, Gemini, AWS Bedrock, Azure OpenAI, vLLM,
                  Ollama, or internal open-weight endpoints. Core enforcement runs in-process with zero GPU
                  requirement.
                </p>
              </div>

              <div className="space-y-3">
                <div className={`flex flex-wrap gap-1 border-b ${t.border}`}>
                  {(Object.keys(FRAMEWORK_SNIPPETS) as FrameworkKey[]).map((key) => {
                    const isActive = framework === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setFramework(key)}
                        className={`px-3.5 py-2 text-[13px] font-medium border-b-2 -mb-px transition-colors cursor-pointer ${
                          isActive
                            ? dark
                              ? 'border-zinc-100 text-zinc-100'
                              : 'border-zinc-900 text-zinc-900'
                            : dark
                            ? 'border-transparent text-zinc-400 hover:text-zinc-200'
                            : 'border-transparent text-zinc-500 hover:text-zinc-900'
                        }`}
                      >
                        {FRAMEWORK_SNIPPETS[key].label}
                      </button>
                    );
                  })}
                </div>
                <p className={`text-[13.5px] ${t.body}`}>{activeSnippet.note}</p>
                <CodeBlock
                  lang={activeSnippet.lang}
                  label={activeSnippet.filename}
                  code={activeSnippet.code}
                  dark={dark}
                />
              </div>

              <div className="space-y-3 pt-2">
                <h3 className={`text-[15px] font-medium ${t.heading}`}>CLI Reference</h3>
                <div className={`rounded-xl border overflow-x-auto ${t.card}`}>
                  <table className="w-full text-left border-collapse text-[13.5px]">
                    <thead>
                      <tr className={`border-b font-mono text-[11px] uppercase tracking-wider ${t.tableHead}`}>
                        <th className="py-3 px-4 font-medium">Command</th>
                        <th className="py-3 px-4 font-medium">Description</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${t.tableDivide}`}>
                      <tr>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <code className={t.inlineCode}>causant serve</code>
                        </td>
                        <td className={`py-3 px-4 ${t.body}`}>
                          Starts the local control plane &amp; web console (
                          <code className={t.inlineCode}>--port 8765</code>,{' '}
                          <code className={t.inlineCode}>--db &lt;path&gt;</code>,{' '}
                          <code className={t.inlineCode}>--open</code>).
                        </td>
                      </tr>
                      <tr>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <code className={t.inlineCode}>causant audit</code>
                        </td>
                        <td className={`py-3 px-4 ${t.body}`}>
                          Compiles shadow logs into an OWASP AgBOM JSON inventory, starter{' '}
                          <code className={t.inlineCode}>causant.yaml</code> policy, and replay FPR summary.
                        </td>
                      </tr>
                      <tr>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <code className={t.inlineCode}>causant ui</code>
                        </td>
                        <td className={`py-3 px-4 ${t.body}`}>
                          Opens a read-only local browser viewer for exported AgBOM and telemetry JSONL files.
                        </td>
                      </tr>
                      <tr>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <code className={t.inlineCode}>causant --version</code>
                        </td>
                        <td className={`py-3 px-4 ${t.body}`}>
                          Prints the installed <code className={t.inlineCode}>causant-core</code> version.
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </section>

            {/* 7. Attribution, AgBOM & Logs */}
            <section id="audit-trail" className={`scroll-mt-20 space-y-5 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Attribution, AgBOM &amp; Tamper-Evident Logs
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  Debug traces only show what a tool did. Enterprise audits require proving{' '}
                  <strong className={`font-medium ${t.heading}`}>for whom</strong> the agent acted, which
                  delegation chain executed it, and whether the record was altered after the fact.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className={`rounded-xl border p-5 space-y-1.5 ${t.card}`}>
                  <div className={`font-medium text-[14.5px] ${t.heading}`}>Dual-Identity Attribution</div>
                  <p className={`text-[13.5px] leading-6 ${t.body}`}>
                    Every row binds the human principal and role (<code className={t.inlineCode}>alice@company.com</code>)
                    separately from the agent hop chain (<code className={t.inlineCode}>lead_agent -&gt; subagent_1</code>),
                    inspectable as a chronological trace timeline.
                  </p>
                </div>
                <div className={`rounded-xl border p-5 space-y-1.5 ${t.card}`}>
                  <div className={`font-medium text-[14.5px] ${t.heading}`}>Hash-Chained Audit Export</div>
                  <p className={`text-[13.5px] leading-6 ${t.body}`}>
                    Export append-only, SHA-256 hash-chained JSONL logs directly from{' '}
                    <code className={t.inlineCode}>http://127.0.0.1:8765</code> alongside your OWASP AgBOM and
                    Slack/webhook alert configuration.
                  </p>
                </div>
              </div>
            </section>

            {/* 8. Reproducible Benchmarks */}
            <section id="benchmarks" className={`scroll-mt-20 space-y-5 border-t pt-12 ${t.border}`}>
              <div className="space-y-2">
                <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                  Reproducible Benchmarks
                </h2>
                <p className={`text-[15px] leading-7 ${t.body}`}>
                  We do not publish opaque marketing scores. Both evaluation suites are reproducible, and we
                  document what failed during blind testing.
                </p>
              </div>

              <div className="space-y-4">
                <div className={`rounded-xl border p-5 space-y-2.5 ${t.card}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className={`text-[15px] font-semibold ${t.heading}`}>
                      1. Live Framework E2E — Untouched ByteDance{' '}
                      <code className={t.inlineCode}>deer-flow</code>
                    </h3>
                    <span className={`font-mono text-[11.5px] ${t.muted}`}>15 LOC integration</span>
                  </div>
                  <p className={`text-[14px] leading-6 ${t.body}`}>
                    Tested against live indirect prompt injection (<code className={t.inlineCode}>.env</code>{' '}
                    exfiltration), MCP schema rug-pulls, ToxicSkills, memory poisoning, sub-agent scope
                    escalation, and loop cascades: exploit success dropped from{' '}
                    <code className={t.inlineCode}>83.3%</code> to <code className={t.inlineCode}>0.0%</code>{' '}
                    (6/6 blocked) with <code className={t.inlineCode}>0.0%</code> shadow FPR at{' '}
                    <code className={t.inlineCode}>0.435 ms</code> p50 /{' '}
                    <code className={t.inlineCode}>0.776 ms</code> p95 inline latency.
                  </p>
                </div>

                <div className={`rounded-xl border p-5 space-y-3.5 ${t.card}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className={`text-[15px] font-semibold ${t.heading}`}>
                      2. Open 320-Case Red-Team Gauntlet (Before &rarr; After)
                    </h3>
                    <span className={`font-mono text-[11.5px] ${t.muted}`}>0.73 ms p50 warm</span>
                  </div>
                  <p className={`text-[14px] leading-6 ${t.body}`}>
                    Our initial blind run against an unmodified engine caught{' '}
                    <strong className={`font-medium ${t.heading}`}>10 real bypasses</strong> (loopback/IPv6
                    SSRF, backslash authority confusion, open-redirect params, SQL comment smuggling,{' '}
                    <code className={t.inlineCode}>MIN</code>/<code className={t.inlineCode}>MAX</code> oracles,
                    and memory override phrasing) plus <strong className={`font-medium ${t.heading}`}>60 HITL over-blocks</strong>.
                    After hardening those parsers and verifying against unseen mutations, the untouched suite
                    passes <code className={t.inlineCode}>300/300</code> in-scope (
                    <code className={t.inlineCode}>0.0%</code> hard-negative FPR across 50 traps) while
                    explicitly leaving <code className={t.inlineCode}>20/20</code> documented out-of-scope
                    cases as <code className={t.inlineCode}>ALLOW</code>.
                  </p>
                  <CodeBlock
                    lang="bash"
                    label="verify with your own JSON payloads"
                    code="python benchmarks/run_redteam_320.py --file your_cases.json"
                    dark={dark}
                  />
                </div>
              </div>
            </section>

            {/* 9. Honest Threat Model & Privacy */}
            <section id="threat-model" className={`scroll-mt-20 space-y-6 border-t pt-12 ${t.border}`}>
              <div className="flex flex-wrap items-end justify-between gap-3">
                <div className="space-y-2">
                  <h2 className={`text-2xl font-semibold tracking-tight ${t.heading}`}>
                    Honest Threat Model &amp; Privacy Contract
                  </h2>
                  <p className={`text-[15px] leading-7 ${t.body}`}>
                    Every real security control has hard boundaries. Know both sides before deploying.
                  </p>
                </div>
                <a
                  href="https://github.com/ShreyashF130/Causant/blob/main/docs/THREAT_MODEL.md"
                  target="_blank"
                  rel="noreferrer"
                  className={`inline-flex items-center gap-1.5 text-[13px] font-medium ${
                    dark ? 'text-zinc-200 hover:text-white underline underline-offset-4 decoration-zinc-700' : 'text-zinc-800 hover:text-zinc-950 underline underline-offset-4 decoration-zinc-300'
                  }`}
                >
                  <span>Read full THREAT_MODEL.md</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className={`rounded-xl border p-5 space-y-3 ${t.card}`}>
                  <h3 className={`text-[14px] font-semibold ${t.heading}`}>
                    Deterministically Enforced (In-Scope)
                  </h3>
                  <ul className={`space-y-2 text-[13.5px] leading-6 list-disc pl-4 ${t.body}`}>
                    <li>Monotonic caller-to-subagent permission attenuation</li>
                    <li>Atomic spend, loop, and handoff circuit breakers</li>
                    <li>Opaque handle gating against external secret egress</li>
                    <li>TOFU MCP schema and Skill manifest pinning</li>
                    <li>Role-bounded tool access and sensitive SQL declassification</li>
                    <li>Fail-closed behavior when policy state is unavailable</li>
                  </ul>
                </div>

                <div className={`rounded-xl border p-5 space-y-3 ${t.card}`}>
                  <h3 className={`text-[14px] font-semibold ${t.heading}`}>
                    Explicit Non-Guarantees (Out-of-Scope)
                  </h3>
                  <ul className={`space-y-2 text-[13.5px] leading-6 list-disc pl-4 ${t.body}`}>
                    <li>Pure zero-tool text hallucinations or factual errors</li>
                    <li>Semantic paraphrasing of context the caller is authorized to read</li>
                    <li>Compromised host OS, root privileges, or container escapes</li>
                    <li>Timing side-channels or covert out-of-band exfiltration</li>
                  </ul>
                </div>
              </div>

              <div
                className={`rounded-xl border p-5 text-[14px] leading-7 ${
                  dark
                    ? 'border-emerald-500/25 bg-emerald-500/[0.04] text-zinc-300'
                    : 'border-emerald-200 bg-emerald-50/70 text-zinc-700'
                }`}
              >
                <strong className={`font-semibold ${t.heading}`}>Zero-Phone-Home Privacy Contract:</strong>{' '}
                Causant runs 100% in-process inside your VPC with no mandatory cloud backend. Local audit logs
                persist metadata only—observed keys, redacted resource hints, digests, and verdicts—supporting{' '}
                <strong className={`font-medium ${t.heading}`}>India DPDP (May 2027)</strong>,{' '}
                <strong className={`font-medium ${t.heading}`}>EU AI Act (Art. 12 &amp; 14)</strong>,{' '}
                <strong className={`font-medium ${t.heading}`}>GDPR</strong>, and{' '}
                <strong className={`font-medium ${t.heading}`}>SOC 2</strong> review workflows. Optional
                multi-seat SSO and enterprise sidecar deployments are available for design partners.
              </div>
            </section>
          </div>
        </main>
      </div>
    </div>
  );
}