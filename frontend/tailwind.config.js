/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Cairo', 'Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        en: ['Inter', 'Cairo', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
      },
      colors: {
        navy: {
          950: '#0A1526',
          900: '#0F1E36',
          800: '#162A4A',
          700: '#1E3A63',
        },
        canvas: '#F4F7FA',
        borderline: '#E2E8F0',
        risk: {
          critical: '#DC2626',
          high: '#EA580C',
          medium: '#EAB308',
          low: '#16A34A',
        },
      },
      borderRadius: {
        card: '8px',
        btn: '4px',
      },
    },
  },
  plugins: [],
}
