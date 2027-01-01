/* Panthera onca — Local Webcam Hand-Tracking & Optical Gesture Engine (100% In-Browser)
 *
 * Engine A (Precision): MediaPipe Tasks Vision HandLandmarker (21 3D hand landmarks, WASM local inference).
 *   - Index Tip (#8)           -> Glowing Air Cursor over #spatial-stage
 *   - Thumb + Index Pinch      -> Grab & Drag floating spatial card (or click dock/controls)
 *   - Two-Hand Pinch Spread    -> Pinch-to-Scale active spatial card
 *   - Fast Horizontal Swipe    -> Scrub forensic timeline backward / forward
 *   - Downward Flick w/ Grab   -> Dismiss spatial card to dock
 *   - Closed Fist (hold 0.9s)  -> Toggle Timeline Play / Pause
 *
 * Engine B (Zero-Dependency Local Fallback): Weighted Optical Motion Centroid + Vector Tracker
 *   - Automatically activates if MediaPipe CDN is unavailable / air-gapped.
 *   - Drives glowing Air Cursor + Reticle + Motion Vector Arrow + Left/Right Scrub + Up/Down Layout Cycle.
 */

const SPATIAL_CAM = {
  stream: null,
  rafId: null,
  engine: 'none', // 'mediapipe' | 'optical'
  handLandmarker: null,
  allowExternalMediaPipe: false, // Air-gapped default: never calls external CDNs unless user opts in
  mirror: true,
  showSkeleton: true,
  handsOnly: true, // Default privacy & precision mode: suppress room background, render only active hand silhouette
  bgFrame: null,   // Float32Array adaptive background model (160x90 RGBA)
  prevFrame: null,
  prevCentroid: null,
  smoothCursor: { x: 0.5, y: 0.5 },
  cursorActive: false,
  grabbedCardId: null,
  grabOffset: { x: 0, y: 0 },
  grabStartY: 0,
  grabStartTime: 0,
  twoHandStartDist: null,
  twoHandStartScale: 1,
  fistStartAt: 0,
  lastSwipeAt: 0,
  lastGesture: 'Aguardando mão...',
  lastWristX: null,
  lastWristTime: 0,
  pinchStartAt: 0,
  pinchStartPos: { x: 0, y: 0 },
  pinchMoved: false,
  hoveredEl: null,
  dwellTargetId: null,
  dwellStartAt: 0,
  HAND_CONNECTIONS: [
    [0, 1], [1, 2], [2, 3], [3, 4],
    [0, 5], [5, 6], [6, 7], [7, 8],
    [5, 9], [9, 10], [10, 11], [11, 12],
    [9, 13], [13, 14], [14, 15], [15, 16],
    [13, 17], [17, 18], [18, 19], [19, 20],
    [0, 17],
  ],
};

function _spSetCamBadge(text, cls = 'text-emerald-300') {
  const el = document.getElementById('sp-cam-engine');
  if (el) {
    el.textContent = text;
    el.className = `text-[9.5px] font-mono font-bold ${cls}`;
  }
}

function _spSetGesture(label, active = false) {
  SPATIAL_CAM.lastGesture = label;
  const el = document.getElementById('sp-cam-status');
  if (el) {
    el.textContent = label;
    el.className = `px-2 py-0.5 rounded-full text-[9.5px] font-bold ${active ? 'bg-amber-500/25 text-amber-200 border border-amber-500/45' : 'bg-gray-900 text-emerald-300 border border-gray-800'}`;
  }
}

function toggleSpatialMirror() {
  SPATIAL_CAM.mirror = !SPATIAL_CAM.mirror;
  const vid = document.getElementById('sp-cam-video');
  if (vid) vid.style.transform = SPATIAL_CAM.mirror ? 'scaleX(-1)' : 'none';
  const btn = document.getElementById('sp-cam-mirror-btn');
  if (btn) btn.textContent = SPATIAL_CAM.mirror ? 'Espelho: ON' : 'Espelho: OFF';
}

function toggleSpatialSkeleton() {
  SPATIAL_CAM.showSkeleton = !SPATIAL_CAM.showSkeleton;
  const btn = document.getElementById('sp-cam-skel-btn');
  if (btn) btn.textContent = SPATIAL_CAM.showSkeleton ? 'Esqueleto: ON' : 'Esqueleto: OFF';
}

function toggleSpatialHandsOnly() {
  SPATIAL_CAM.handsOnly = !SPATIAL_CAM.handsOnly;
  const btn = document.getElementById('sp-cam-bg-btn');
  if (btn) {
    btn.textContent = SPATIAL_CAM.handsOnly ? 'Só Mãos: ON' : 'Só Mãos: OFF';
    btn.className = SPATIAL_CAM.handsOnly
      ? 'px-2 py-1 rounded bg-emerald-600/30 hover:bg-emerald-600/45 border border-emerald-500/45 text-emerald-200 font-bold'
      : 'px-2 py-1 rounded bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-300 font-semibold';
  }
  const vid = document.getElementById('sp-cam-video');
  if (vid) vid.style.opacity = SPATIAL_CAM.handsOnly ? (SPATIAL_CAM.engine === 'mediapipe' ? '0' : '0.06') : '1';
  showToast(
    SPATIAL_CAM.handsOnly
      ? 'Filtro de fundo ativo: exibindo apenas silhueta das mãos (privacidade máxima).'
      : 'Filtro de fundo desativado: exibindo imagem normal da webcam.',
    'info'
  );
}

function recalibrateSpatialBackground() {
  SPATIAL_CAM.bgFrame = null;
  showToast('Fundo recapturado — mantenha apenas as mãos em movimento para melhor isolamento.', 'success');
}

function _isSkinToneYCbCr(r, g, b) {
  // Lighting-tolerant YCbCr skin chrominance band (zero CDN, pure JS)
  const y = 0.299 * r + 0.587 * g + 0.114 * b;
  if (y < 42) return false;
  const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
  const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
  return cb >= 77 && cb <= 129 && cr >= 131 && cr <= 175;
}

function _positionAirCursor(normX, normY, stateCls = '', label = '') {
  const cur = document.getElementById('sp-air-cursor');
  const stage = document.getElementById('spatial-stage');
  if (!cur || !stage) return;
  const rect = stage.getBoundingClientRect();
  const sx = rect.width * Math.max(0.02, Math.min(0.98, normX));
  const sy = rect.height * Math.max(0.02, Math.min(0.98, normY));
  cur.classList.remove('hidden');
  cur.style.transform = `translate(${sx}px, ${sy}px)`;
  cur.classList.toggle('is-pinching', stateCls === 'pinch');
  cur.classList.toggle('is-swipe', stateCls === 'swipe');
  const lbl = document.getElementById('sp-air-cursor-lbl');
  if (lbl) lbl.textContent = label;
  return { stageX: sx, stageY: sy, clientX: rect.left + sx, clientY: rect.top + sy };
}

function _findCardAtStagePoint(stageX, stageY) {
  const entries = Array.from(document.querySelectorAll('.spatial-card'))
    .map(el => ({ el, z: Number(el.style.zIndex || 0), id: el.getAttribute('data-card-id') }))
    .sort((a, b) => b.z - a.z);
  const stage = document.getElementById('spatial-stage');
  if (!stage) return null;
  const sRect = stage.getBoundingClientRect();
  const cx = sRect.left + stageX;
  const cy = sRect.top + stageY;
  for (const item of entries) {
    const r = item.el.getBoundingClientRect();
    if (cx >= r.left && cx <= r.right && cy >= r.top && cy <= r.bottom) {
      return item;
    }
  }
  return null;
}

async function _tryLoadMediaPipe() {
  if (SPATIAL_CAM.handLandmarker) return true;
  // 0) Check vendor manifest before attempting dynamic import so air-gapped boots emit ZERO 404 errors
  let hasLocalMediaPipe = false;
  try {
    const mRes = await fetch('./vendor/MANIFEST.json', { cache: 'no-store' });
    if (mRes.ok) {
      const m = await mRes.json();
      hasLocalMediaPipe = Boolean(m?.mediapipe_bundled || (m?.libraries || []).some(l => String(l.package || '').includes('mediapipe')));
    }
  } catch { /* ignore manifest probe failure */ }
  if (hasLocalMediaPipe) {
    try {
      const mod = await Promise.race([
        import('./vendor/mediapipe/vision_bundle.mjs?v=2027.51'),
        new Promise((_, rej) => setTimeout(() => rej(new Error('local-timeout')), 6000)),
      ]);
      const vision = await mod.FilesetResolver.forVisionTasks('./vendor/mediapipe/wasm');
      // Try GPU WebGL delegate first; seamlessly fall back to CPU WASM if GPU unavailable
      try {
        SPATIAL_CAM.handLandmarker = await mod.HandLandmarker.createFromOptions(vision, {
          baseOptions: {
            modelAssetPath: './vendor/mediapipe/hand_landmarker.task',
            delegate: 'GPU',
          },
          runningMode: 'VIDEO',
          numHands: 2,
          minHandDetectionConfidence: 0.55,
          minHandPresenceConfidence: 0.55,
          minTrackingConfidence: 0.55,
        });
      } catch {
        SPATIAL_CAM.handLandmarker = await mod.HandLandmarker.createFromOptions(vision, {
          baseOptions: {
            modelAssetPath: './vendor/mediapipe/hand_landmarker.task',
            delegate: 'CPU',
          },
          runningMode: 'VIDEO',
          numHands: 2,
          minHandDetectionConfidence: 0.55,
          minHandPresenceConfidence: 0.55,
          minTrackingConfidence: 0.55,
        });
      }
      return true;
    } catch (mpErr) {
      console.warn('Local MediaPipe HandLandmarker init skipped:', mpErr);
    }
  }
  if (!SPATIAL_CAM.allowExternalMediaPipe && window.PANTHERA_ALLOW_EXTERNAL_MEDIAPIPE !== true) {
    return false;
  }
  try {
    const mod = await Promise.race([
      import('https://cdn.jsdelivr.net/npm/@mediapipe/tasks-vision@0.10.14/vision_bundle.mjs'),
      new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 5500)),
    ]);
    const vision = await mod.FilesetResolver.forVisionTasks(
      'https://cdn.jsdelivr.net/npm/@mediapipe/tasks-vision@0.10.14/wasm'
    );
    SPATIAL_CAM.handLandmarker = await mod.HandLandmarker.createFromOptions(vision, {
      baseOptions: {
        modelAssetPath: 'https://storage.googleapis.com/mediapipe-models/hand_landmarker/hand_landmarker/float16/1/hand_landmarker.task',
        delegate: 'GPU',
      },
      runningMode: 'VIDEO',
      numHands: 2,
    });
    return true;
  } catch {
    return false;
  }
}

function _drawLandmarks(ctx, w, h, hands) {
  ctx.clearRect(0, 0, w, h);
  if (SPATIAL_CAM.handsOnly) {
    ctx.fillStyle = '#040912';
    ctx.fillRect(0, 0, w, h);
  }
  if (!SPATIAL_CAM.showSkeleton || !hands?.length) return;
  for (const lm of hands) {
    ctx.save();
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.92)';
    ctx.shadowColor = '#22d3ee';
    ctx.shadowBlur = SPATIAL_CAM.handsOnly ? 10 : 4;
    ctx.lineWidth = SPATIAL_CAM.handsOnly ? 2.6 : 2;
    for (const [a, b] of SPATIAL_CAM.HAND_CONNECTIONS) {
      const p1 = lm[a];
      const p2 = lm[b];
      const x1 = (SPATIAL_CAM.mirror ? 1 - p1.x : p1.x) * w;
      const x2 = (SPATIAL_CAM.mirror ? 1 - p2.x : p2.x) * w;
      ctx.beginPath();
      ctx.moveTo(x1, p1.y * h);
      ctx.lineTo(x2, p2.y * h);
      ctx.stroke();
    }
    ctx.shadowBlur = 0;
    lm.forEach((p, idx) => {
      const x = (SPATIAL_CAM.mirror ? 1 - p.x : p.x) * w;
      const y = p.y * h;
      ctx.beginPath();
      ctx.arc(x, y, idx === 4 || idx === 8 ? 5.5 : 3, 0, Math.PI * 2);
      ctx.fillStyle = idx === 8 ? '#f59e0b' : (idx === 4 ? '#10b981' : '#e0f2fe');
      ctx.fill();
    });
    ctx.restore();
  }
}

function _isFist(lm) {
  const wrist = lm[0];
  const tips = [8, 12, 16, 20];
  const mcps = [5, 9, 13, 17];
  let curled = 0;
  for (let i = 0; i < 4; i++) {
    const dt = Math.hypot(lm[tips[i]].x - wrist.x, lm[tips[i]].y - wrist.y);
    const dm = Math.hypot(lm[mcps[i]].x - wrist.x, lm[mcps[i]].y - wrist.y);
    if (dt < dm * 1.15) curled += 1;
  }
  return curled >= 4;
}

function _processMediaPipeHands(hands, nowMs) {
  if (!hands?.length) {
    if (SPATIAL_CAM.grabbedCardId) {
      const el = document.querySelector(`.spatial-card[data-card-id="${SPATIAL_CAM.grabbedCardId}"]`);
      el?.classList.remove('is-dragging');
      SPATIAL_CAM.grabbedCardId = null;
    }
    SPATIAL_CAM.twoHandStartDist = null;
    SPATIAL_CAM.fistStartAt = 0;
    document.getElementById('sp-air-cursor')?.classList.add('hidden');
    _spSetGesture('Mostre a mão para a câmera...', false);
    return;
  }

  const h1 = hands[0];
  const idx = h1[8];
  const thm = h1[4];
  const rawX = SPATIAL_CAM.mirror ? 1 - idx.x : idx.x;
  const rawY = idx.y;
  SPATIAL_CAM.smoothCursor.x += (rawX - SPATIAL_CAM.smoothCursor.x) * 0.4;
  SPATIAL_CAM.smoothCursor.y += (rawY - SPATIAL_CAM.smoothCursor.y) * 0.4;

  const pinchDist = Math.hypot(idx.x - thm.x, idx.y - thm.y);
  const pinchThresh = 0.055 + ((100 - spatialState.noiseThreshold) * 0.0006);
  const isPinch = pinchDist < pinchThresh;

  // 2-Hand Pinch Spread => Scale active card
  if (hands.length === 2) {
    const h2 = hands[1];
    const p2 = Math.hypot(h2[8].x - h2[4].x, h2[8].y - h2[4].y) < pinchThresh * 1.2;
    if (isPinch && p2) {
      const handDist = Math.hypot(h1[8].x - h2[8].x, h1[8].y - h2[8].y);
      const topEntry = Object.entries(spatialState.cardTransforms)
        .filter(([, t]) => !t.dismissed)
        .sort((a, b) => b[1].z - a[1].z)[0];
      if (topEntry) {
        if (!SPATIAL_CAM.twoHandStartDist) {
          SPATIAL_CAM.twoHandStartDist = Math.max(0.05, handDist);
          SPATIAL_CAM.twoHandStartScale = topEntry[1].scale;
        } else {
          const factor = handDist / SPATIAL_CAM.twoHandStartDist;
          topEntry[1].scale = Math.max(0.7, Math.min(1.45, Number((SPATIAL_CAM.twoHandStartScale * factor).toFixed(2))));
          const el = document.querySelector(`.spatial-card[data-card-id="${topEntry[0]}"]`);
          if (el) el.style.transform = `translate(${topEntry[1].x}px, ${topEntry[1].y}px) scale(${topEntry[1].scale})`;
        }
        _positionAirCursor(SPATIAL_CAM.smoothCursor.x, SPATIAL_CAM.smoothCursor.y, 'pinch', 'Escala 2 Mãos');
        _spSetGesture('Pinça 2 Mãos: Escalando', true);
      }
      return;
    }
  }
  SPATIAL_CAM.twoHandStartDist = null;

  // Closed Fist hold (0.9s) => Play/Pause timeline
  if (_isFist(h1)) {
    if (!SPATIAL_CAM.fistStartAt) SPATIAL_CAM.fistStartAt = nowMs;
    if (nowMs - SPATIAL_CAM.fistStartAt > 900) {
      SPATIAL_CAM.fistStartAt = nowMs + 1200; // cooldown
      toggleSpatialPlay();
      _spSetGesture(spatialState.playing ? 'Punho: ▶ Play' : 'Punho: ⏸ Pause', true);
      return;
    }
    _spSetGesture('Punho detectado...', true);
    _positionAirCursor(SPATIAL_CAM.smoothCursor.x, SPATIAL_CAM.smoothCursor.y, 'pinch', 'Play/Pause');
    return;
  }
  SPATIAL_CAM.fistStartAt = 0;

  const pt = _positionAirCursor(
    SPATIAL_CAM.smoothCursor.x,
    SPATIAL_CAM.smoothCursor.y,
    isPinch ? 'pinch' : '',
    isPinch ? 'Pinça' : 'Apontando'
  );
  if (!pt) return;

  // Live air-hover highlight on selectable items, action buttons & theme pills
  const elUnder = document.elementFromPoint(pt.clientX, pt.clientY);
  const target = elUnder?.closest?.('.spatial-item, .sp-theme-action-btn, .sp-theme-pill');
  if (SPATIAL_CAM.hoveredEl && SPATIAL_CAM.hoveredEl !== target) {
    SPATIAL_CAM.hoveredEl.classList.remove('is-air-hover');
  }
  if (target) {
    target.classList.add('is-air-hover');
    SPATIAL_CAM.hoveredEl = target;
  } else {
    SPATIAL_CAM.hoveredEl = null;
  }

  // Grab & Drag with Pinch OR Quick Pinch-Tap to Select/Click
  if (isPinch) {
    if (!SPATIAL_CAM.pinchStartAt) {
      SPATIAL_CAM.pinchStartAt = nowMs;
      SPATIAL_CAM.pinchStartPos = { x: pt.stageX, y: pt.stageY };
      SPATIAL_CAM.pinchMoved = false;
    } else if (Math.hypot(pt.stageX - SPATIAL_CAM.pinchStartPos.x, pt.stageY - SPATIAL_CAM.pinchStartPos.y) > 18) {
      SPATIAL_CAM.pinchMoved = true;
    }

    // Only start dragging the window if user actually holds & moves (not hovering an action button)
    if (SPATIAL_CAM.pinchMoved && !SPATIAL_CAM.grabbedCardId && !(target && target.classList.contains('sp-theme-action-btn'))) {
      const hit = _findCardAtStagePoint(pt.stageX, pt.stageY);
      if (hit) {
        SPATIAL_CAM.grabbedCardId = hit.id;
        const t = spatialState.cardTransforms[hit.id];
        spatialState.zTop += 1;
        t.z = spatialState.zTop;
        document.querySelectorAll('.spatial-card').forEach(c => c.classList.remove('is-active'));
        hit.el.classList.add('is-active', 'is-dragging');
        hit.el.style.zIndex = String(t.z);
        SPATIAL_CAM.grabOffset = { x: pt.stageX - t.x, y: pt.stageY - t.y };
        SPATIAL_CAM.grabStartY = pt.stageY;
        SPATIAL_CAM.grabStartTime = nowMs;
      }
    } else if (SPATIAL_CAM.grabbedCardId) {
      const t = spatialState.cardTransforms[SPATIAL_CAM.grabbedCardId];
      const el = document.querySelector(`.spatial-card[data-card-id="${SPATIAL_CAM.grabbedCardId}"]`);
      if (t && el) {
        t.x = Math.round(pt.stageX - SPATIAL_CAM.grabOffset.x);
        t.y = Math.round(pt.stageY - SPATIAL_CAM.grabOffset.y);
        el.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.scale})`;
      }
    }
    _spSetGesture(SPATIAL_CAM.grabbedCardId ? 'Pinça: Arrastando Janela' : (target ? 'Pinça: Selecionando...' : 'Pinça ativa'), true);
    return;
  }

  // Released pinch -> Quick Tap triggers Click/Select OR Long Drag checks downward flick dismiss
  if (SPATIAL_CAM.pinchStartAt) {
    const tapDur = nowMs - SPATIAL_CAM.pinchStartAt;
    const wasQuickTap = tapDur < 360 && !SPATIAL_CAM.pinchMoved;
    SPATIAL_CAM.pinchStartAt = 0;
    if (wasQuickTap && SPATIAL_CAM.hoveredEl) {
      const curEl = document.getElementById('sp-air-cursor');
      curEl?.classList.remove('is-click-pulse');
      void curEl?.offsetWidth;
      curEl?.classList.add('is-click-pulse');
      SPATIAL_CAM.hoveredEl.click();
      _spSetGesture('Pinça: Item Selecionado ✓', true);
      return;
    }
  }

  if (SPATIAL_CAM.grabbedCardId) {
    const gid = SPATIAL_CAM.grabbedCardId;
    const el = document.querySelector(`.spatial-card[data-card-id="${gid}"]`);
    el?.classList.remove('is-dragging');
    const dy = pt.stageY - SPATIAL_CAM.grabStartY;
    const dt = nowMs - SPATIAL_CAM.grabStartTime;
    if (dy > 180 && dt < 420) {
      dismissSpatialCard(gid);
      showToast('Janela descartada por gesto! (Clique em ↺ para restaurar)', 'info');
    }
    SPATIAL_CAM.grabbedCardId = null;
  }

  // Open-palm horizontal flick => Scrub timeline
  const wristX = SPATIAL_CAM.mirror ? 1 - h1[0].x : h1[0].x;
  if (SPATIAL_CAM.lastWristX !== null && nowMs - SPATIAL_CAM.lastSwipeAt > 550) {
    const dt = Math.max(16, nowMs - SPATIAL_CAM.lastWristTime);
    const vx = (wristX - SPATIAL_CAM.lastWristX) / dt; // norm units/ms
    const minVel = 0.0014 + (spatialState.noiseThreshold - 50) * 0.000018;
    if (Math.abs(vx) > minVel) {
      SPATIAL_CAM.lastSwipeAt = nowMs;
      if (vx > 0) {
        stepSpatialFrame(1);
        _spSetGesture('Swipe → Avançar', true);
      } else {
        stepSpatialFrame(-1);
        _spSetGesture('Swipe ← Voltar', true);
      }
      _positionAirCursor(SPATIAL_CAM.smoothCursor.x, SPATIAL_CAM.smoothCursor.y, 'swipe', vx > 0 ? '→' : '←');
    } else {
      _spSetGesture('Apontando (pince p/ arrastar)', false);
    }
  }
  SPATIAL_CAM.lastWristX = wristX;
  SPATIAL_CAM.lastWristTime = nowMs;
}

function _processOpticalMotion(video, ctx, overlayCtx, nowMs) {
  const w = 160;
  const h = 90;
  ctx.drawImage(video, 0, 0, w, h);
  const frame = ctx.getImageData(0, 0, w, h).data;
  const ow = overlayCtx.canvas.width;
  const oh = overlayCtx.canvas.height;
  overlayCtx.clearRect(0, 0, ow, oh);

  // Initialize adaptive background model on first frame or after recalibration
  if (!SPATIAL_CAM.bgFrame || SPATIAL_CAM.bgFrame.length !== frame.length) {
    SPATIAL_CAM.bgFrame = new Float32Array(frame.length);
    for (let i = 0; i < frame.length; i++) SPATIAL_CAM.bgFrame[i] = frame[i];
  }

  // Keep raw video hidden/dimmed when "Só Mãos" privacy filter is active
  if (video && video.style.opacity !== (SPATIAL_CAM.handsOnly ? '0.06' : '1')) {
    video.style.opacity = SPATIAL_CAM.handsOnly ? '0.06' : '1';
  }
  if (SPATIAL_CAM.handsOnly) {
    // Deep obsidian backdrop so only the extracted hand silhouette glows
    overlayCtx.fillStyle = 'rgba(4, 9, 18, 0.94)';
    overlayCtx.fillRect(0, 0, ow, oh);
  }

  const bg = SPATIAL_CAM.bgFrame;
  const outImg = SPATIAL_CAM.handsOnly ? overlayCtx.createImageData(ow, oh) : null;
  const outData = outImg ? outImg.data : null;

  if (SPATIAL_CAM.prevFrame) {
    let sumX = 0;
    let sumY = 0;
    let count = 0;
    let leftDiff = 0;
    let rightDiff = 0;
    const step = SPATIAL_CAM.handsOnly ? 1 : 2;
    const sxScale = ow / w;
    const syScale = oh / h;

    for (let y = 0; y < h; y += step) {
      for (let x = 0; x < w; x += step) {
        const i = (y * w + x) * 4;
        const r = frame[i];
        const g = frame[i + 1];
        const b = frame[i + 2];

        const prevDiff = Math.abs(r - SPATIAL_CAM.prevFrame[i])
          + Math.abs(g - SPATIAL_CAM.prevFrame[i + 1]);
        const bgDiff = Math.abs(r - bg[i]) + Math.abs(g - bg[i + 1]) + Math.abs(b - bg[i + 2]);
        const isSkin = _isSkinToneYCbCr(r, g, b);

        // Adaptive background learning (slowly absorbs walls/chairs/lighting; freezes on foreground hands)
        const alpha = (bgDiff > 55 && isSkin) ? 0.008 : 0.045;
        bg[i] += (r - bg[i]) * alpha;
        bg[i + 1] += (g - bg[i + 1]) * alpha;
        bg[i + 2] += (b - bg[i + 2]) * alpha;

        // Hands-Only selection: foreground pixel (bgDiff) OR moving skin pixel (prevDiff + YCbCr)
        const isHandCandidate = SPATIAL_CAM.handsOnly
          ? (isSkin && (bgDiff > 42 || prevDiff > 22))
          : (prevDiff > 34);

        const mx = SPATIAL_CAM.mirror ? (w - 1 - x) : x;

        // Render extracted hand silhouette directly onto the dark overlay canvas
        if (outData && isHandCandidate) {
          const ox0 = Math.floor(mx * sxScale);
          const oy0 = Math.floor(y * syScale);
          const isHotEdge = prevDiff > 30;
          const cr = isHotEdge ? 250 : 34;
          const cg = isHotEdge ? 195 : 211;
          const cb = isHotEdge ? 60 : 238;
          for (let dy = 0; dy < 2; dy++) {
            const py = oy0 + dy;
            if (py >= oh) continue;
            for (let dx = 0; dx < 2; dx++) {
              const px = ox0 + dx;
              if (px >= ow) continue;
              const oi = (py * ow + px) * 4;
              outData[oi] = cr;
              outData[oi + 1] = cg;
              outData[oi + 2] = cb;
              outData[oi + 3] = isHotEdge ? 245 : 190;
            }
          }
        }

        // Motion centroid tracking (use tighter edge-movement condition so static skin doesn't drag cursor)
        const trackHit = SPATIAL_CAM.handsOnly
          ? (isSkin && (prevDiff > 24 || bgDiff > 64))
          : (prevDiff > 34);

        if (trackHit) {
          sumX += mx;
          sumY += y;
          count += 1;
          if (mx < w / 2) leftDiff += 1;
          else rightDiff += 1;
          if (!SPATIAL_CAM.handsOnly && SPATIAL_CAM.showSkeleton && count % 3 === 0) {
            overlayCtx.fillStyle = 'rgba(34, 211, 238, 0.35)';
            overlayCtx.fillRect((mx / w) * ow, (y / h) * oh, 4, 4);
          }
        }
      }
    }

    if (outImg) overlayCtx.putImageData(outImg, 0, 0);

    const sens = Math.round(32 + ((spatialState.noiseThreshold ?? 70) - 50) * 1.9);
    const trackScale = SPATIAL_CAM.handsOnly ? 2.4 : 1.0; // step=1 yields ~4x pixels vs step=2
    const normCount = count / trackScale;
    const bar = document.getElementById('sp-cam-motion-bar');
    if (bar) bar.style.width = `${Math.min(100, Math.round((normCount / Math.max(1, sens * 1.6)) * 100))}%`;
    const fpsEl = document.getElementById('sp-cam-fps');
    if (fpsEl) {
      if (SPATIAL_CAM._lastFpsAt) {
        const dt = nowMs - SPATIAL_CAM._lastFpsAt;
        if (dt > 0 && dt < 2000) fpsEl.textContent = `🔒 ${Math.round(1000 / dt)} fps`;
      }
      SPATIAL_CAM._lastFpsAt = nowMs;
    }
    if (normCount > Math.max(10, sens * 0.4)) {
      const cx = (sumX / count) / w;
      const cy = (sumY / count) / h;
      SPATIAL_CAM.smoothCursor.x += (cx - SPATIAL_CAM.smoothCursor.x) * 0.28;
      SPATIAL_CAM.smoothCursor.y += (cy - SPATIAL_CAM.smoothCursor.y) * 0.28;
      const pos = _positionAirCursor(SPATIAL_CAM.smoothCursor.x, SPATIAL_CAM.smoothCursor.y, normCount > sens ? 'swipe' : '', '');

      // Dwell-to-select (1.1s steady hold over any spatial card item outside the camera HUD)
      if (pos && document.elementFromPoint) {
        const hitEl = document.elementFromPoint(pos.clientX, pos.clientY);
        const targetItem = (hitEl && !hitEl.closest('#sp-cam-panel')) ? hitEl.closest('.spatial-item') : null;
        if (targetItem) {
          const tid = targetItem.getAttribute('data-item-key') || targetItem.textContent?.slice(0, 24) || 'item';
          if (SPATIAL_CAM.dwellTargetId === tid) {
            if (nowMs - SPATIAL_CAM.dwellStartAt > 1100) {
              SPATIAL_CAM.dwellStartAt = nowMs + 99999; // prevent repeat bounce
              targetItem.click();
              _spSetGesture('Selecionado (Dwell)!', true);
            }
          } else {
            SPATIAL_CAM.dwellTargetId = tid;
            SPATIAL_CAM.dwellStartAt = nowMs;
          }
        } else {
          SPATIAL_CAM.dwellTargetId = null;
        }
      }

      if (SPATIAL_CAM.showSkeleton) {
        const ox = SPATIAL_CAM.smoothCursor.x * ow;
        const oy = SPATIAL_CAM.smoothCursor.y * oh;
        overlayCtx.strokeStyle = '#f59e0b';
        overlayCtx.lineWidth = 2;
        overlayCtx.beginPath();
        overlayCtx.arc(ox, oy, 14, 0, Math.PI * 2);
        overlayCtx.stroke();
        if (SPATIAL_CAM.prevCentroid) {
          overlayCtx.beginPath();
          overlayCtx.moveTo(SPATIAL_CAM.prevCentroid.x * ow, SPATIAL_CAM.prevCentroid.y * oh);
          overlayCtx.lineTo(ox, oy);
          overlayCtx.strokeStyle = '#22d3ee';
          overlayCtx.stroke();
        }
      }

      if (normCount > sens && nowMs - SPATIAL_CAM.lastSwipeAt > 620) {
        const dx = SPATIAL_CAM.prevCentroid ? (cx - SPATIAL_CAM.prevCentroid.x) : 0;
        const dy = SPATIAL_CAM.prevCentroid ? (cy - SPATIAL_CAM.prevCentroid.y) : 0;
        if (Math.abs(dx) > 0.08 || Math.abs(leftDiff - rightDiff) / trackScale > sens * 0.35) {
          SPATIAL_CAM.lastSwipeAt = nowMs;
          const goRight = dx > 0.04 || rightDiff > leftDiff * 1.25;
          stepSpatialFrame(goRight ? 1 : -1);
          _spSetGesture(goRight ? 'Aceno → Avançar' : 'Aceno ← Voltar', true);
        } else if (Math.abs(dy) > 0.14) {
          SPATIAL_CAM.lastSwipeAt = nowMs;
          const presets = ['grid', 'fan', 'stack'];
          const next = presets[(presets.indexOf(SPATIAL_CAM._optPreset || 'grid') + 1) % 3];
          SPATIAL_CAM._optPreset = next;
          arrangeSpatialCards(next);
          _spSetGesture(`Gesto Vertical: ${next}`, true);
        } else {
          _spSetGesture(`Mãos ativas (${Math.round(normCount)})`, true);
        }
      } else {
        _spSetGesture(`Rastreando mãos (${Math.round(normCount)})`, false);
      }
      SPATIAL_CAM.prevCentroid = { x: cx, y: cy };
    } else {
      SPATIAL_CAM.prevCentroid = null;
      _spSetGesture('Aguardando gesto...', false);
    }
  }
  SPATIAL_CAM.prevFrame = new Uint8ClampedArray(frame);
}

async function _populateCameraDevices(activeDeviceId = '') {
  const sel = document.getElementById('sp-cam-device-select');
  if (!sel || !navigator.mediaDevices?.enumerateDevices) return;
  try {
    const devs = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'videoinput');
    if (devs.length <= 1) {
      sel.classList.add('hidden');
      return;
    }
    sel.innerHTML = devs.map((d, i) => `<option value="${escapeHtml(d.deviceId)}" ${d.deviceId === activeDeviceId ? 'selected' : ''}>${escapeHtml(d.label || `Câmera ${i + 1}`)}</option>`).join('');
    sel.classList.remove('hidden');
  } catch { /* ignore */ }
}

function _setCamLegend(engine) {
  const leg = document.getElementById('sp-cam-legend');
  if (!leg) return;
  if (engine === 'mediapipe') {
    leg.innerHTML = '<b class="text-cyan-300">MediaPipe 21-Pontos:</b> Indicador = Cursor • Pinça = Arrastar • 2 Mãos = Escalar • Punho (1s) = Play/Pause • Deslizar ↓ = Descartar';
  } else if (engine === 'simulator') {
    leg.innerHTML = '<b class="text-amber-300">Modo Simulador:</b> Libere a câmera no navegador/macOS ou clique em ↻ Reconectar. Use ← ⏯ ↕ → para testar a linha do tempo.';
  } else {
    leg.innerHTML = '<b class="text-emerald-300">Óptico Local (Zero CDN):</b> Aceno ←/→ = Timeline • Aceno ↑/↓ = Layout • Manter parado (1s) = Selecionar item. <span class="text-gray-500">Para pinça 21-pontos offline, adicione o pacote em <code>frontend/vendor/mediapipe/</code>.</span>';
  }
}

async function _acquireCameraStream(deviceId = '') {
  const constraints = deviceId
    ? { video: { deviceId: { exact: deviceId }, width: { ideal: 640 }, height: { ideal: 360 } }, audio: false }
    : { video: { width: { ideal: 640 }, height: { ideal: 360 }, facingMode: 'user' }, audio: false };
  try {
    return await navigator.mediaDevices.getUserMedia(constraints);
  } catch (e) {
    // Relaxed fallback for webcams rejecting ideal constraints or facingMode
    if (!deviceId && e?.name !== 'NotAllowedError') {
      return await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    }
    throw e;
  }
}

async function switchSpatialCameraDevice(deviceId) {
  if (!deviceId) return;
  SPATIAL_CAM.selectedDeviceId = deviceId;
  await retrySpatialCamera();
}

async function retrySpatialCamera() {
  if (SPATIAL_CAM.stream) {
    SPATIAL_CAM.stream.getTracks().forEach(t => t.stop());
    SPATIAL_CAM.stream = null;
  }
  if (SPATIAL_CAM.rafId) {
    cancelAnimationFrame(SPATIAL_CAM.rafId);
    SPATIAL_CAM.rafId = null;
  }
  const panel = document.getElementById('sp-cam-panel');
  if (panel) panel.classList.add('hidden');
  await toggleSpatialCamera();
}

async function toggleSpatialCamera() {
  const panel = document.getElementById('sp-cam-panel');
  const btn = document.getElementById('sp-cam-btn');
  const video = document.getElementById('sp-cam-video');
  const overlay = document.getElementById('sp-cam-overlay');
  const workCanvas = document.getElementById('sp-cam-canvas');

  if (SPATIAL_CAM.stream) {
    SPATIAL_CAM.stream.getTracks().forEach(t => t.stop());
    SPATIAL_CAM.stream = null;
    if (SPATIAL_CAM.rafId) cancelAnimationFrame(SPATIAL_CAM.rafId);
    SPATIAL_CAM.rafId = null;
    SPATIAL_CAM.prevFrame = null;
    SPATIAL_CAM.bgFrame = null;
    SPATIAL_CAM.grabbedCardId = null;
    spatialState.camStream = null;
    panel?.classList.add('hidden');
    document.getElementById('sp-air-cursor')?.classList.add('hidden');
    if (btn) btn.textContent = '📷 Gestos Ar (Opt-In)';
    showToast('Webcam de gestos desligada.', 'info');
    return;
  }

  if (panel && !panel.classList.contains('hidden')) {
    panel.classList.add('hidden');
    document.getElementById('sp-air-cursor')?.classList.add('hidden');
    return;
  }

  if (!navigator.mediaDevices?.getUserMedia) {
    panel?.classList.remove('hidden');
    _spSetCamBadge('🧪 Simulador (Sem Webcam)', 'text-amber-300');
    _spSetGesture('Use ← ⏯ ↕ → para testar', false);
    return showToast('Webcam indisponível — abrindo HUD em modo simulador.', 'info');
  }

  try {
    const stream = await _acquireCameraStream(SPATIAL_CAM.selectedDeviceId || '');
    SPATIAL_CAM.stream = stream;
    spatialState.camStream = stream;
    const activeTrackId = stream.getVideoTracks?.()[0]?.getSettings?.().deviceId || '';
    if (video) {
      video.muted = true;
      video.playsInline = true;
      video.autoplay = true;
      video.srcObject = stream;
      video.style.transform = SPATIAL_CAM.mirror ? 'scaleX(-1)' : 'none';
      video.style.opacity = SPATIAL_CAM.handsOnly ? '0.06' : '1';
      SPATIAL_CAM.bgFrame = null; // fresh background model per session
      await video.play();
    }
    await _populateCameraDevices(activeTrackId);
    panel?.classList.remove('hidden');
    if (btn) btn.textContent = '⏹ Parar Webcam';
    _spSetCamBadge('Carregando rastreamento...', 'text-amber-300');
    _spSetGesture('Inicializando...', false);

    // Try MediaPipe 21-landmark engine ONLY if bundled locally (zero 404s)
    const mpOk = await _tryLoadMediaPipe();
    if (!SPATIAL_CAM.stream) return; // user closed during load
    if (mpOk) {
      SPATIAL_CAM.engine = 'mediapipe';
      if (video && SPATIAL_CAM.handsOnly) video.style.opacity = '0';
      _spSetCamBadge('✨ MediaPipe 21-Pontos (Só Mãos)', 'text-cyan-300');
      _setCamLegend('mediapipe');
      showToast('MediaPipe 21-pontos ativo (100% local)! Detecta APENAS mãos humanas — ignore rosto e fundo.', 'success');
    } else {
      SPATIAL_CAM.engine = 'optical';
      _spSetCamBadge('⚡ Só Mãos • Óptico Local', 'text-emerald-300');
      _setCamLegend('optical');
      showToast('Webcam ativa no modo Óptico Local! Acene ←/→, ↑/↓ ou segure sobre um item.', 'success');
    }

    const workCtx = workCanvas?.getContext('2d', { willReadFrequently: true });
    const overlayCtx = overlay?.getContext('2d');
    let lastVideoTime = -1;

    const loop = (nowMs) => {
      if (!SPATIAL_CAM.stream || !video || !overlayCtx) return;
      if (video.readyState >= 2) {
        if (SPATIAL_CAM.engine === 'mediapipe' && SPATIAL_CAM.handLandmarker) {
          if (video.currentTime !== lastVideoTime) {
            lastVideoTime = video.currentTime;
            try {
              const res = SPATIAL_CAM.handLandmarker.detectForVideo(video, nowMs);
              _drawLandmarks(overlayCtx, overlay.width, overlay.height, res.landmarks);
              _processMediaPipeHands(res.landmarks, nowMs);
              const bar = document.getElementById('sp-cam-motion-bar');
              if (bar) bar.style.width = `${Math.min(100, (res.landmarks?.length || 0) * 50)}%`;
              const fpsEl = document.getElementById('sp-cam-fps');
              if (fpsEl) {
                if (SPATIAL_CAM._lastFpsAt) {
                  const dt = nowMs - SPATIAL_CAM._lastFpsAt;
                  if (dt > 0 && dt < 2000) fpsEl.textContent = `🔒 ${Math.round(1000 / dt)} fps`;
                }
                SPATIAL_CAM._lastFpsAt = nowMs;
              }
            } catch (detErr) {
              console.warn('MediaPipe frame error, switching to optical:', detErr);
              SPATIAL_CAM.engine = 'optical';
              _spSetCamBadge('⚡ Óptico Local (Fallback)', 'text-emerald-300');
              _setCamLegend('optical');
            }
          }
        } else if (workCtx) {
          _processOpticalMotion(video, workCtx, overlayCtx, nowMs);
        }
      }
      SPATIAL_CAM.rafId = requestAnimationFrame(loop);
    };
    SPATIAL_CAM.rafId = requestAnimationFrame(loop);
  } catch (err) {
    panel?.classList.remove('hidden');
    _spSetCamBadge('🧪 Simulador (Sem Permissão)', 'text-amber-300');
    _setCamLegend('simulator');
    _spSetGesture(err?.name === 'NotAllowedError' ? 'Permissão negada — libere a câmera' : 'Sem câmera detectada', true);
    const msg = (err && err.name === 'NotAllowedError')
      ? 'Permissão de câmera bloqueada. Clique no ícone de câmera/cadeado na barra do navegador ou libere em Ajustes do Sistema → Privacidade → Câmera.'
      : `Sem câmera ativa (${err?.name || 'erro'}) — HUD aberto em modo simulador.`;
    showToast(msg, 'info');
  }
}

function simulateAirGesture(kind) {
  if (kind === 'left') { stepSpatialFrame(-1); _spSetGesture('Simulado: Swipe ←', true); }
  else if (kind === 'right') { stepSpatialFrame(1); _spSetGesture('Simulado: Swipe →', true); }
  else if (kind === 'play') { toggleSpatialPlay(); _spSetGesture('Simulado: Punho Play/Pause', true); }
  else if (kind === 'cycle') {
    const presets = ['grid', 'fan', 'stack'];
    const next = presets[(presets.indexOf(SPATIAL_CAM._optPreset || 'grid') + 1) % 3];
    SPATIAL_CAM._optPreset = next;
    arrangeSpatialCards(next);
    _spSetGesture(`Simulado: Layout ${next}`, true);
  }
}

/* ---------- Spatial Room Fullscreen Toggle (Native API + Viewport Fallback) ---------- */
function _syncSpatialFullscreenBtn(isFs) {
  const btn = document.getElementById('sp-fullscreen-btn');
  if (btn) {
    btn.textContent = isFs ? '🗗 Sair Tela Cheia' : '⛶ Tela Cheia';
    btn.classList.toggle('bg-amber-500', isFs);
    btn.classList.toggle('text-black', isFs);
    btn.classList.toggle('text-amber-200', !isFs);
    btn.classList.toggle('bg-gray-800', !isFs);
  }
  if (typeof arrangeSpatialCards === 'function') {
    setTimeout(() => arrangeSpatialCards(SPATIAL_CAM._optPreset || 'grid', true), 120);
  }
}

async function toggleSpatialFullscreen() {
  const host = document.getElementById('view-spatial');
  if (!host) return;
  const nativeFsEl = document.fullscreenElement || document.webkitFullscreenElement;
  const cssActive = host.classList.contains('is-spatial-fullscreen');

  if (nativeFsEl === host || cssActive) {
    host.classList.remove('is-spatial-fullscreen');
    if (nativeFsEl) {
      try {
        if (document.exitFullscreen) await document.exitFullscreen();
        else if (document.webkitExitFullscreen) document.webkitExitFullscreen();
      } catch { /* ignore */ }
    }
    _syncSpatialFullscreenBtn(false);
    return;
  }

  // Always apply viewport fullscreen fallback immediately so embedded webviews work seamlessly too
  host.classList.add('is-spatial-fullscreen');
  _syncSpatialFullscreenBtn(true);
  try {
    if (host.requestFullscreen) await host.requestFullscreen();
    else if (host.webkitRequestFullscreen) host.webkitRequestFullscreen();
  } catch {
    // Embedded preview/webview may disallow native fullscreen; CSS viewport mode stays active
  }
}

document.addEventListener('fullscreenchange', () => {
  const host = document.getElementById('view-spatial');
  if (!host) return;
  if (!document.fullscreenElement && !document.webkitFullscreenElement && !host.classList.contains('is-spatial-fullscreen')) {
    _syncSpatialFullscreenBtn(false);
  } else if (!document.fullscreenElement && host.classList.contains('is-spatial-fullscreen')) {
    // User pressed ESC in native fullscreen -> exit CSS mode too
    host.classList.remove('is-spatial-fullscreen');
    _syncSpatialFullscreenBtn(false);
  }
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const host = document.getElementById('view-spatial');
    if (host?.classList.contains('is-spatial-fullscreen') && !document.fullscreenElement) {
      host.classList.remove('is-spatial-fullscreen');
      _syncSpatialFullscreenBtn(false);
    }
  }
});
