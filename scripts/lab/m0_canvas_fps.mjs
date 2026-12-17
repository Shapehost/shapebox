// Optional measurement on an already connected Playwright desktop page.
// Keep capture local to the page. Return only counts, geometry and timings.
export async function measureCanvasFPS(page, durationMs = 10000) {
  if (!Number.isInteger(durationMs) || durationMs < 1000 || durationMs > 60000) {
    throw Error('canvas measurement requires 1000 to 60000 milliseconds');
  }
  return page.evaluate(async duration => {
    const selector = '#desktop-screen canvas';
    const canvas = document.querySelector(selector);
    if (!canvas || !canvas.width || !canvas.height) throw Error('desktop canvas absent');
    const {width, height} = canvas;
    const valid = () => document.visibilityState === 'visible' &&
      document.querySelectorAll(selector).length === 1 && document.querySelector(selector) === canvas &&
      canvas.width === width && canvas.height === height &&
      canvas.checkVisibility({opacityProperty: true, visibilityProperty: true});
    if (!valid()) throw Error('desktop canvas unavailable');
    const video = document.createElement('video');
    const stream = canvas.captureStream();
    const [track] = stream.getVideoTracks();
    let callback, timeout, warmup, sample;
    const observer = new MutationObserver(check);
    let fail;
    function check() {
      if (!valid() || track.readyState !== 'live' || track.muted) fail();
    }
    try {
      return await new Promise((resolve, reject) => {
        fail = () => reject(Error('desktop canvas capture interrupted'));
        observer.observe(document, {subtree: true, childList: true, attributes: true, attributeFilter: ['width', 'height']});
        document.addEventListener('visibilitychange', check);
        track.addEventListener('ended', fail);
        track.addEventListener('mute', fail);
        video.onerror = fail;
        video.muted = true;
        video.srcObject = stream;
        timeout = setTimeout(fail, 10000);
        const warmupMs = 1000;
        let frames = 0, callbacks = 0;
        function begin() {
          check();
          const start = performance.now(), initial = frames, prior = callbacks;
          sample = setTimeout(() => {
            check();
            const elapsed = performance.now() - start;
            if (elapsed < duration - 1 || elapsed > duration + 1000) return fail();
            // The browser can submit multiple frames between callbacks.
            const count = frames - initial;
            resolve({schema: 'm0-canvas-capture/v1', width, height, warmup_ms: warmupMs,
              requested_ms: duration, elapsed_ms: elapsed, callbacks: callbacks - prior,
              presented_frames: count, capture_fps: count * 1000 / elapsed});
          }, duration);
        }
        function frame(_, metadata) {
          if (!Number.isSafeInteger(metadata.presentedFrames) || metadata.presentedFrames <= frames ||
              metadata.width !== width || metadata.height !== height) return fail();
          if (!callbacks) {
            clearTimeout(timeout);
            warmup = setTimeout(begin, warmupMs);
          }
          frames = metadata.presentedFrames;
          callbacks++;
          callback = video.requestVideoFrameCallback(frame);
        }
        callback = video.requestVideoFrameCallback(frame);
        video.play().catch(fail);
      });
    } finally {
      clearTimeout(timeout);
      clearTimeout(warmup);
      clearTimeout(sample);
      observer.disconnect();
      document.removeEventListener('visibilitychange', check);
      track.removeEventListener('ended', fail);
      track.removeEventListener('mute', fail);
      if (callback !== undefined) video.cancelVideoFrameCallback(callback);
      stream.getTracks().forEach(t => t.stop());
      video.onerror = null;
      video.srcObject = null;
    }
  }, durationMs);
}
