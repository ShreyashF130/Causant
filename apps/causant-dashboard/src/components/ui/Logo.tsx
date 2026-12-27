import React from "react";

interface LogoProps {
  size?: "sm" | "md" | "lg";
  showWordmark?: boolean;
}

export function Logo({ size = "md", showWordmark = true }: LogoProps) {
  const dimensions = {
    sm: { icon: 24, text: "text-lg" },
    md: { icon: 32, text: "text-xl" },
    lg: { icon: 44, text: "text-2xl" },
  }[size];

  return (
    <div className="flex items-center gap-3 select-none">
      <svg
        width={dimensions.icon}
        height={dimensions.icon}
        viewBox="0 0 48 48"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="shrink-0 drop-shadow-[0_0_12px_rgba(99,102,241,0.4)]"
      >
        <defs>
          <linearGradient id="causalGradientTop" x1="4" y1="4" x2="44" y2="24" gradientUnits="userSpaceOnUse">
            <stop stopColor="#6366F1" />
            <stop offset="1" stopColor="#06B6D4" />
          </linearGradient>
          <linearGradient id="causalGradientBottom" x1="44" y1="24" x2="4" y2="44" gradientUnits="userSpaceOnUse">
            <stop stopColor="#06B6D4" />
            <stop offset="1" stopColor="#6366F1" />
          </linearGradient>
        </defs>

        {/* Upper Causal Trajectory Arc */}
        <path
          d="M 38 12 C 30 4, 16 6, 10 14 C 4 22, 4 26, 10 34 C 16 42, 30 44, 38 36"
          stroke="url(#causalGradientTop)"
          strokeWidth="4.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        {/* Directed Node Vector Head (Convergence Point) */}
        <circle cx="38" cy="12" r="3.5" fill="#06B6D4" />
        <circle cx="38" cy="36" r="3.5" fill="#6366F1" />
        <circle cx="8" cy="24" r="3.5" fill="#818CF8" />

        {/* Interception Beam */}
        <line
          x1="8"
          y1="24"
          x2="28"
          y2="24"
          stroke="url(#causalGradientBottom)"
          strokeWidth="3.5"
          strokeDasharray="2 3"
          strokeLinecap="round"
        />
        <circle cx="28" cy="24" r="4.5" fill="#06B6D4" className="animate-pulse" />
      </svg>

      {showWordmark && (
       // Change this line inside Logo.tsx (around line 43):
<span className={`font-bold tracking-tight text-white ${dimensions.text}`}>
  Causant<span className="text-causant-accent">.</span>
</span>
      )}
    </div>
  );
}