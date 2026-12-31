/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        panthera: {
          bg: '#060911',
          panel: '#0b101b',
          border: '#1f2937',
          amber: '#f59e0b',
          emerald: '#10b981',
          cyan: '#06b6d4',
        },
      },
    },
  },
  plugins: [],
};
