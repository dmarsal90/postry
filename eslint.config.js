import security from 'eslint-plugin-security';

export default [
  security.configs.recommended,
  { files: ['src/**', 'bin/**', 'scripts/**'], rules: { complexity: ['error', 20] } },
];
