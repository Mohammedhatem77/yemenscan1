/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'IBM Plex Sans Arabic', 'Cairo', 'system-ui', '-apple-system', 'sans-serif'],
        ar: ['IBM Plex Sans Arabic', 'Cairo', 'system-ui', 'sans-serif'],
        en: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
      },
      colors: {
        soc: {
          bg: '#090D16',
          sidebar: '#0C121E',
          card: '#111827',
          elevated: '#161F33',
          border: '#1E293B',
          borderGlow: '#2A3A54',
          blue: '#3B82F6',
          cyan: '#06B6D4',
        },
        navy: {
          950: '#090D16',
          900: '#0C121E',
          800: '#111827',
          700: '#1E293B',
        },
        canvas: '#090D16',
        borderline: '#1E293B',
        severity: {
          critical: '#EF4444',
          high: '#F97316',
          medium: '#EAB308',
          low: '#3B82F6',
          safe: '#10B981',
          info: '#94A3B8',
        },
        risk: {
          critical: '#EF4444',
          high: '#F97316',
          medium: '#EAB308',
          low: '#3B82F6',
        },
      },
      borderRadius: {
        card: '10px',
        btn: '6px',
      },
      boxShadow: {
        'soc-card': '0 4px 20px -2px rgba(0, 0, 0, 0.45), inset 0 1px 0 0 rgba(255, 255, 255, 0.03)',
        'soc-active': 'inset 0 0 0 1px rgba(59, 130, 246, 0.38), inset 0 0 18px rgba(6, 182, 212, 0.08)',
      },
    },
  },
  plugins: [],
}
