const { parentPort, workerData } = require('worker_threads');

try {
  const { pattern, flags, text } = workerData;
  const regex = new RegExp(pattern, flags);
  const start = performance.now();
  const match = regex.test(text);
  const duration = performance.now() - start;

  parentPort.postMessage({ success: true, match, duration });
} catch (err) {
  parentPort.postMessage({ success: false, error: err.message });
}