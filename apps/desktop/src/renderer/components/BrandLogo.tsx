import { useId } from 'react';

export interface BrandLogoProps {
  size?: number;
  className?: string;
}

/**
 * Vector Apple macOS squircle brand mark for Claude-VM:
 * overlapping isolated VM container panes with a split security shield core.
 */
export function BrandLogo({ size = 32, className }: BrandLogoProps) {
  const uid = useId().replace(/:/g, '');
  const bgId = `cvm-bg-${uid}`;
  const rimId = `cvm-rim-${uid}`;
  const backId = `cvm-back-${uid}`;
  const frontId = `cvm-front-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 128 128"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <defs>
        <linearGradient id={bgId} x1="64" y1="6" x2="64" y2="122" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1E96FF" />
          <stop offset="55%" stopColor="#0A7AFF" />
          <stop offset="100%" stopColor="#0051C8" />
        </linearGradient>
        <linearGradient id={rimId} x1="64" y1="6" x2="64" y2="122" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.52" />
          <stop offset="40%" stopColor="#FFFFFF" stopOpacity="0.12" />
          <stop offset="100%" stopColor="#002A66" stopOpacity="0.22" />
        </linearGradient>
        <linearGradient id={backId} x1="28" y1="30" x2="86" y2="80" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.68" />
          <stop offset="100%" stopColor="#D7E9FF" stopOpacity="0.46" />
        </linearGradient>
        <linearGradient id={frontId} x1="40" y1="42" x2="100" y2="96" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.98" />
          <stop offset="100%" stopColor="#E5F0FF" stopOpacity="0.9" />
        </linearGradient>
      </defs>
      <rect x="6" y="6" width="116" height="116" rx="28" fill={`url(#${bgId})`} />
      <rect x="7" y="7" width="114" height="114" rx="27" stroke={`url(#${rimId})`} strokeWidth="2" />
      <rect x="26" y="30" width="58" height="48" rx="10" fill={`url(#${backId})`} />
      <rect x="42" y="42" width="58" height="50" rx="10" fill={`url(#${frontId})`} />
      <path
        d="M71 54.5L57.5 60.2V67.8C57.5 76.2 63.3 83.2 71 86C78.7 83.2 84.5 76.2 84.5 67.8V60.2L71 54.5Z"
        fill="#0071E3"
      />
      <path
        d="M71 57.6V82.7C76.7 80.4 81.3 74.8 81.3 67.8V62.3L71 57.6Z"
        fill="#FFFFFF"
        fillOpacity="0.88"
      />
    </svg>
  );
}
