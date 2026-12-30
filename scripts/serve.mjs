/*
 * Small static file server for dist/. No dependencies.
 * Usage: npm run dev    (builds first, then serves)
 * Port: PORT=4173 by default.
 */
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const port = Number(process.env.PORT || 4173);
const host = process.env.HOST || '0.0.0.0';

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

function send(response, status, body, headers) {
  response.writeHead(status, Object.assign({ 'Content-Type': 'text/plain; charset=utf-8' }, headers || {}));
  response.end(body);
}

const server = http.createServer(async (request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    send(response, 405, 'Method not allowed.\n', { Allow: 'GET, HEAD' });
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(new URL(request.url, 'http://localhost').pathname);
  } catch (error) {
    send(response, 400, 'Bad request.\n');
    return;
  }

  let relative = pathname.replace(/^\/+/, '');
  if (relative === '' || relative.endsWith('/')) {
    relative += 'index.html';
  }
  const file = path.resolve(root, relative);
  if (file !== root && !file.startsWith(root + path.sep)) {
    send(response, 403, 'Forbidden.\n');
    return;
  }

  try {
    const info = await stat(file);
    if (!info.isFile()) {
      send(response, 404, 'Not found.\n');
      return;
    }
    const body = await readFile(file);
    response.writeHead(200, {
      'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream',
      'Content-Length': body.length,
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer'
    });
    response.end(request.method === 'HEAD' ? undefined : body);
  } catch (error) {
    send(response, 404, 'Not found.\n');
  }
});

server.listen(port, host, () => {
  console.log('Listing Guard is running at http://localhost:' + port);
  console.log('Press Ctrl+C to stop.');
});
