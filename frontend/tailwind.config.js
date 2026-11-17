/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        tac: {
          bg: '#121315',             // Tactical Canvas
          surface: '#181A1E',        // Primary surface / panels
          elevated: '#282C34',       // Elevated surface / dialogs / active items
          hover: '#202328',          // Row / button hover state
          border: '#383D47',         // Crisp structural 1px border
          borderSubtle: '#282C34',   // Low-contrast internal partition
          borderActive: '#94A3B8',   // Active / focused border
          primary: '#F3F4F6',        // High-contrast linen off-white
          secondary: '#9CA3AF',      // Sage gray secondary text
          muted: '#717684',          // Subtle text / metadata
          accent: '#E11D48',         // Precision Crimson tactical accent
          accentHover: '#F43F5E',    // Carmine hover
          accentSecondary: '#94A3B8',// Cool Steel / Titanium secondary accent
          critical: '#F16B7A',       // Rose Crimson
          high: '#B88AE2',           // Amethyst Violet
          medium: '#D8CF84',         // Soft Pale Yellow
          low: '#B0A2C7',            // Dusty Lavender
          unassessed: '#A0A0AA',     // Neutral Silver Grey
          success: '#E2E8F0',        // Neutral Silver Verified
          info: '#CBD5E1',           // Silver Slate
          // Lifecycle Status Indicators
          statusPending: '#D8CF84',      // Soft Pale Yellow
          statusActive: '#B88AE2',       // Amethyst Violet
          statusCompleted: '#E2E8F0',    // Neutral Silver Verified
          statusRejected: '#F16B7A',     // Rose Crimson
          statusBlocked: '#B0A2C7',      // Dusty Lavender
          statusSkipped: '#A0A0AA',      // Neutral Grey
          statusInconclusive: '#A0A0AA', // Neutral Silver Grey Warning
        }
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      borderRadius: {
        xs: '2px',
        sm: '3px',
        DEFAULT: '4px',
        md: '6px',
        lg: '8px',
      },
      boxShadow: {
        'tac-dropdown': '0 8px 24px -4px rgba(0, 0, 0, 0.75)',
        'tac-modal': '0 20px 48px -8px rgba(0, 0, 0, 0.85)',
      },
      animation: {
        'fade-in': 'fadeIn 0.15s cubic-bezier(0.16, 1, 0.3, 1) forwards',
        'slide-up': 'slideUp 0.18s cubic-bezier(0.16, 1, 0.3, 1) forwards',
        'slide-in-right': 'slideInRight 0.2s cubic-bezier(0.16, 1, 0.3, 1) forwards',
      },
      keyframes: {
        fadeIn: {
          '0%': { opacity: '0' },
          '100%': { opacity: '1' },
        },
        slideUp: {
          '0%': { opacity: '0', transform: 'translateY(8px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
        slideInRight: {
          '0%': { opacity: '0', transform: 'translateX(20px)' },
          '100%': { opacity: '1', transform: 'translateX(0)' },
        },
      }
    },
  },
  plugins: [],
}
