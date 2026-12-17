import adapterStatic from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
	plugins: [
		tailwindcss(),
		sveltekit({
			preprocess: vitePreprocess(),
			adapter: adapterStatic({
				pages: 'build',
				assets: 'build',
				fallback: 'index.html',
				precompress: false,
				strict: false
			}),
			paths: {
				base: '/ui'
			},
			alias: {
				$lib: 'src/lib'
			},
			dynamicCompileOptions({ filename }) {
				if (!filename.includes('node_modules')) {
					return { runes: true };
				}
			}
		})
	],
	resolve: {
		conditions: ['browser']
	},
	test: {
		environment: 'jsdom',
		include: ['tests/**/*.test.ts', 'src/**/*.test.ts']
	},
	server: {
		proxy: {
			'/health': 'http://127.0.0.1:8080',
			'/ready': 'http://127.0.0.1:8080',
			'/metrics': 'http://127.0.0.1:8080',
			'/.well-known': 'http://127.0.0.1:8080',
			'/sign-up': 'http://127.0.0.1:8080',
			'/sign-in': 'http://127.0.0.1:8080',
			'/sign-out': 'http://127.0.0.1:8080',
			'/session': 'http://127.0.0.1:8080',
			'/sessions': 'http://127.0.0.1:8080',
			'/api-keys': 'http://127.0.0.1:8080',
			'/oauth2': 'http://127.0.0.1:8080',
			'/admin': 'http://127.0.0.1:8080',
			'/scim': 'http://127.0.0.1:8080',
			'/saml': 'http://127.0.0.1:8080',
			'/forward-auth': 'http://127.0.0.1:8080'
		}
	}
});
