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
          bg: '#111512',             // Tactical Canvas
          surface: '#191F1A',        // Primary surface / panels
          elevated: '#263027',       // Elevated surface / dialogs / active items
          hover: '#222B23',          // Row / button hover state
          border: '#394339',         // Crisp structural 1px border
          borderSubtle: '#252D26',   // Low-contrast internal partition
          borderActive: '#546354',   // Active / focused border
          primary: '#E9EFE3',        // High-contrast linen off-white
          secondary: '#A0AA9F',      // Sage gray secondary text
          muted: '#6C776B',          // Subtle text / metadata
          accent: '#C4E36C',         // Acid lime (deliberate brand accent)
          accentHover: '#D4EE85',    // Acid lime hover
          accentSecondary: '#83B49D',// Sage teal secondary accent
          critical: '#F06464',       // Crimson coral
          high: '#E9A34A',           // Warm amber
          medium: '#E5D36D',         // Ochre yellow
          low: '#83B49D',            // Sage teal
          success: '#68B99A',        // Emerald sage
          info: '#8CB8D8',           // Slate blue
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
