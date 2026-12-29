import React from 'react';

interface YemScanLogoProps {
  size?: number;
  withText?: boolean;
  textClassName?: string;
  tagline?: string;
}

export const YemScanLogo: React.FC<YemScanLogoProps> = ({
  size = 34,
  withText = true,
  textClassName = 'text-white font-bold text-base tracking-tight leading-none',
  tagline,
}) => {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <div className="relative flex items-center justify-center shrink-0">
        <svg
          width={size}
          height={size}
          viewBox="0 0 64 64"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          aria-label="YemScan Shield & Radar Logo"
        >
          <defs>
            <linearGradient id="ysShieldStroke" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#3B82F6" />
              <stop offset="60%" stopColor="#06B6D4" />
              <stop offset="100%" stopColor="#3B82F6" />
            </linearGradient>
            <radialGradient id="ysShieldFill" cx="50%" cy="42%" r="55%">
              <stop offset="0%" stopColor="#172554" />
              <stop offset="100%" stopColor="#090D16" />
            </radialGradient>
            <linearGradient id="ysRadarSweep" x1="32" y1="31" x2="48" y2="17" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.05" />
              <stop offset="100%" stopColor="#06B6D4" stopOpacity="0.5" />
            </linearGradient>
          </defs>

          {/* Outer Shield */}
          <path
            d="M32 5L10 14V30.2C10 44.5 19.3 55.8 32 59.5C44.7 55.8 54 44.5 54 30.2V14L32 5Z"
            fill="url(#ysShieldFill)"
            stroke="url(#ysShieldStroke)"
            strokeWidth="3"
            strokeLinejoin="round"
          />

          {/* Radar Sweep Wedge */}
          <path
            d="M32 31L45.5 19.5A17.5 17.5 0 0 0 32 13.5V31Z"
            fill="url(#ysRadarSweep)"
          />

          {/* Concentric Radar Rings */}
          <circle cx="32" cy="31" r="15" stroke="#3B82F6" strokeOpacity="0.38" strokeWidth="1.5" />
          <circle cx="32" cy="31" r="9.5" stroke="#06B6D4" strokeOpacity="0.6" strokeWidth="1.5" strokeDasharray="3 2.5" />

          {/* Crosshair Lines */}
          <line x1="32" y1="14" x2="32" y2="48" stroke="#3B82F6" strokeOpacity="0.35" strokeWidth="1.2" />
          <line x1="15" y1="31" x2="49" y2="31" stroke="#3B82F6" strokeOpacity="0.35" strokeWidth="1.2" />

          {/* Radar Sweep Hand & Core Pulse */}
          <line x1="32" y1="31" x2="44.5" y2="20" stroke="#06B6D4" strokeWidth="2.2" strokeLinecap="round" />
          <circle cx="32" cy="31" r="3.4" fill="#06B6D4" />
          <circle cx="41.5" cy="22.5" r="2.1" fill="#38BDF8" />
        </svg>
      </div>

      {withText && (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className={textClassName}>YemScan</span>
            <span className="px-1.5 py-0.5 text-[9px] font-mono font-semibold uppercase tracking-wider rounded bg-[#3B82F6]/15 text-[#38BDF8] border border-[#3B82F6]/30">
              v2.4
            </span>
          </div>
          {tagline && (
            <p className="text-[10px] text-slate-400 truncate max-w-[225px] 2xl:max-w-none mt-0.5 leading-tight">
              {tagline}
            </p>
          )}
        </div>
      )}
    </div>
  );
};
