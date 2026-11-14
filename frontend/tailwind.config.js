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
        soc: {
          bg: '#0F172A',         // Primary dark background
          surface: '#1E293B',    // Elevated card surface
          card: '#182234',       // Card element surface
          border: '#334155',     // Standard border
          borderLight: '#475569',// Subtle highlight border
          accent: '#3B82F6',     // Restrained primary blue
          accentHover: '#2563EB',// Blue hover
          text: '#F8FAFC',       // Primary crisp text
          textMuted: '#94A3B8',  // Secondary subdued text
          critical: '#EF4444',   // Red critical
          warning: '#F59E0B',    // Amber pending/warning
          success: '#10B981',    // Green terminal success
          indeterminate: '#8B5CF6' // Purple indeterminate
        }
      },
      fontFamily: {
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
      }
    },
  },
  plugins: [],
}
