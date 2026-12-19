/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        sage: {
          DEFAULT: '#87A96B',
          50: '#F4F7F0',
          100: '#DCE5D2',
          200: '#C5D5B4',
          300: '#A6BE8F',
          400: '#87A96B',
          500: '#6E8F53',
          600: '#56723F',
          700: '#425831',
          800: '#304024',
          900: '#202B18',
        },
        walnut: {
          DEFAULT: '#5A3E2B',
          50: '#F8F6EF',
          100: '#EAE2D3',
          200: '#D8C7AE',
          300: '#BFA37E',
          400: '#9E7B54',
          500: '#7C5A3B',
          600: '#5A3E2B',
          700: '#473021',
          800: '#352419',
          900: '#231710',
        },
        amber: {
          glow: '#D5851F',
          soft: '#F7E7CE',
        },
        ivory: '#F8F6EF',
        cream: '#EAE2D3',
        charcoal: '#252A22',
        danger: '#C7473B',
      },
      fontFamily: {
        serif: ['"DM Serif Display"', 'Georgia', 'Cambria', '"Times New Roman"', 'serif'],
        sans: [
          'Inter',
          '"Noto Sans Tamil"',
          '"Noto Sans Devanagari"',
          '-apple-system',
          'BlinkMacSystemFont',
          '"Segoe UI"',
          'Roboto',
          'sans-serif',
        ],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      boxShadow: {
        editorial: '0 10px 28px -12px rgba(37, 42, 34, 0.12), 0 2px 6px -1px rgba(37, 42, 34, 0.06)',
        'editorial-lg': '0 22px 44px -16px rgba(37, 42, 34, 0.18), 0 4px 12px -2px rgba(37, 42, 34, 0.08)',
      },
    },
  },
  plugins: [],
};
