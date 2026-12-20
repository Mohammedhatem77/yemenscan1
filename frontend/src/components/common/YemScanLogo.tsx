import React from 'react';

interface YemScanLogoProps {
  size?: number;
  withText?: boolean;
  textClassName?: string;
}

export const YemScanLogo: React.FC<YemScanLogoProps> = ({
  size = 32,
  withText = true,
  textClassName = 'text-white font-bold text-lg tracking-tight',
}) => {
  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="YemScan Shield Logo"
      >
        <defs>
          <linearGradient id="ysShieldGrad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#22D3EE" />
            <stop offset="55%" stopColor="#0EA5E9" />
            <stop offset="100%" stopColor="#2563EB" />
          </linearGradient>
        </defs>
        {/* Outer Shield Frame */}
        <path
          d="M32 5L10 14.5V30.5C10 44.6 19.4 55.9 32 59.5C44.6 55.9 54 44.6 54 30.5V14.5L32 5Z"
          fill="#07152E"
          stroke="url(#ysShieldGrad)"
          strokeWidth="3.2"
          strokeLinejoin="round"
        />
        {/* Inner Radar Arcs */}
        <circle cx="32" cy="30" r="14" stroke="#0EA5E9" strokeOpacity="0.35" strokeWidth="1.8" />
        <circle cx="32" cy="30" r="9" stroke="#22D3EE" strokeOpacity="0.55" strokeWidth="1.8" />
        {/* Geometric Y */}
        <path
          d="M21 19L32 31L43 19M32 31V48"
          stroke="url(#ysShieldGrad)"
          strokeWidth="4.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      {withText && <span className={textClassName}>YemScan</span>}
    </div>
  );
};
