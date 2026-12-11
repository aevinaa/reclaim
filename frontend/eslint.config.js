// ESLint (checklist V2): production code may not import test code or fixtures,
// and may not read or write browser storage (V9: nothing in localStorage).
import tseslint from 'typescript-eslint'
import reactHooks from 'eslint-plugin-react-hooks'

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'test-results/**', 'playwright-report/**'] },
  {
    files: ['src/**/*.{ts,tsx}'],
    languageOptions: { parser: tseslint.parser },
    plugins: { 'react-hooks': reactHooks },
    rules: {
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'warn',
      'no-restricted-imports': ['error', {
        patterns: [
          { group: ['**/tests/**', '**/fixtures/**', '**/mock*', '**/__mocks__/**'], message: 'production code must not import tests, fixtures or mocks' },
        ],
      }],
      'no-restricted-globals': ['error',
        { name: 'localStorage', message: 'session data stays in memory (V9)' },
        { name: 'sessionStorage', message: 'session data stays in memory (V9)' },
      ],
      'no-restricted-properties': ['error',
        { object: 'window', property: 'localStorage', message: 'session data stays in memory (V9)' },
        { object: 'window', property: 'sessionStorage', message: 'session data stays in memory (V9)' },
      ],
    },
  },
)
