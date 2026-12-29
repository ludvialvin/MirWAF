/** @type {import('tailwindcss').Config} */

// Warna dipetakan ke CSS variable (format channel RGB) agar tema gelap/terang
// dapat diganti hanya dengan mengganti nilai variabel di input.css.
const v = (name) => `rgb(var(--c-${name}) / <alpha-value>)`;

module.exports = {
  content: [
    "./internal/web/templates/**/*.html",
    "./internal/web/static/js/**/*.js"
  ],
  theme: {
    extend: {
      colors: {
        slate: {
          50: v("slate-50"),
          100: v("slate-100"),
          200: v("slate-200"),
          300: v("slate-300"),
          400: v("slate-400"),
          500: v("slate-500"),
          600: v("slate-600"),
          700: v("slate-700"),
          800: v("slate-800"),
          900: v("slate-900"),
          950: v("slate-950")
        },
        brand: {
          50: v("brand-50"),
          100: v("brand-100"),
          200: v("brand-200"),
          300: v("brand-300"),
          400: v("brand-400"),
          500: v("brand-500"),
          600: v("brand-600"),
          700: v("brand-700"),
          800: v("brand-800"),
          900: v("brand-900")
        },
        // Hanya shade teks pastel yang perlu berubah kontras di mode terang.
        rose: { 300: v("rose-300") },
        emerald: { 300: v("emerald-300") },
        amber: { 200: v("amber-200"), 300: v("amber-300") },
        sky: { 300: v("sky-300") },
        violet: { 300: v("violet-300") }
      },
      fontFamily: {
        sans: ["ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "Roboto", "Helvetica Neue", "Arial", "sans-serif"]
      }
    }
  },
  plugins: []
};
