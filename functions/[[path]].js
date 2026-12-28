// functions/[[path]].js
// Cloudflare Pages Functions：激活码鉴权 + 云端存档同步
//
// v11.0 修复（2026-12-28）：老玩家「打包上传云端」报 SQLITE_TOOBIG
// 根因：旧版把整份存档 JSON 作为单个绑定值写进 user_saves.save_data，
// 而 D1 限制「单个 string/BLOB/表行 2,000,000 字节」+「单条 SQL 100,000 字节」。
// 存档随游玩时长累积（剧情历史 / 剧场归档 / 资产键）超过 2MB 即必然失败。
// 方案：存档改为 64KB ASCII 分片 + db.batch() 单事务写入，前端再叠加 gzip 压缩。
// 完全兼容旧版 user_saves 单字段存档（下载时自动回退），无需数据迁移。

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  // 跨域 CORS 请求头
  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  };

  // 处理浏览器预检请求
  if (request.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  // 统一 JSON 响应工具函数
  const send = (data, status = 200) => {
    return new Response(JSON.stringify(data), {
      status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  };

  // 检查 D1 数据库绑定是否存在
  if (!env.DB) {
    return send({
      ok: false,
      code: 'DB_NOT_BOUND',
      msg: '服务端未检测到 D1 数据库绑定，请在 Cloudflare Pages 设置中将 D1 绑定命名为 "DB"'
    }, 500);
  }

  // ---------------------------------------------------------------------------
  // 存档分片基础设施
  // ---------------------------------------------------------------------------
  const CHUNK_SIZE = 64 * 1024;              // 每片 64KB，远低于 D1 单值 2MB / 单语句 100KB
  const MAX_CHUNKS = 240;                    // 上限约 15MB ASCII（gzip 后约 45MB+ 原始 JSON）
  const MAX_PAYLOAD = CHUNK_SIZE * MAX_CHUNKS;

  // 幂等建表：零配置修复，用户不必先去 D1 控制台执行迁移
  const ensureSaveSchema = (db) => db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS user_save_chunks (
      code TEXT NOT NULL,
      idx INTEGER NOT NULL,
      chunk TEXT NOT NULL,
      PRIMARY KEY (code, idx)
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS user_save_meta (
      code TEXT PRIMARY KEY,
      encoding TEXT NOT NULL DEFAULT 'raw',
      stored_encoding TEXT NOT NULL DEFAULT 'base64',
      size INTEGER NOT NULL DEFAULT 0,
      chunks INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT
    )`),
    db.prepare(`CREATE TABLE IF NOT EXISTS user_saves (
      code TEXT PRIMARY KEY,
      save_data TEXT,
      updated_at TEXT
    )`)
  ]);

  const bytesToB64 = (bytes) => {
    let s = '';
    const STEP = 0x8000;
    for (let i = 0; i < bytes.length; i += STEP) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + STEP));
    }
    return btoa(s);
  };

  const b64ToBytes = (b64) => {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };

  // 校验激活码与设备绑定，返回 null 表示通过，否则返回可直接送出的响应
  const authorize = async (code, deviceId) => {
    const row = await env.DB.prepare('SELECT active_devices FROM licenses WHERE code = ?')
      .bind(code.trim())
      .first();
    if (!row) return send({ ok: false, code: 'INVALID_CODE', msg: '未授权的激活码' }, 403);
    let devices = [];
    try { devices = JSON.parse(row.active_devices || '[]'); } catch (e) { devices = []; }
    if (!devices.includes(deviceId)) {
      return send({ ok: false, code: 'DEVICE_NOT_AUTHORIZED', msg: '当前设备已被注销或未登录' }, 403);
    }
    return null;
  };

  try {
    // 1. 验证激活码并绑定设备登录
    if (url.pathname === '/api/login' && request.method === 'POST') {
      const { code, deviceId } = await request.json();
      if (!code || !deviceId) {
        return send({ ok: false, msg: '缺少必要参数：code 或 deviceId' }, 400);
      }

      // 查询激活码记录
      const row = await env.DB.prepare('SELECT * FROM licenses WHERE code = ?')
        .bind(code.trim())
        .first();

      if (!row) {
        return send({ ok: false, msg: '激活码不存在或无效' }, 404);
      }

      let devices = [];
      try {
        devices = JSON.parse(row.active_devices || '[]');
      } catch (e) {
        devices = [];
      }

      // 若当前设备已在列表中，直接放行
      if (devices.includes(deviceId)) {
        return send({ ok: true, msg: '设备已在列表中，登录成功', devicesCount: devices.length });
      }

      const maxLimit = row.max_devices || 2;
      // 检查设备数量限制（2台）
      if (devices.length >= maxLimit) {
        return send({
          ok: false,
          code: 'DEVICE_LIMIT',
          msg: `已达登录设备上限(${maxLimit}台)。请先在其他已登录设备点击“退出登录”，或在此强制解绑旧设备。`
        }, 403);
      }

      // 绑定新设备
      devices.push(deviceId);
      await env.DB.prepare('UPDATE licenses SET active_devices = ? WHERE code = ?')
        .bind(JSON.stringify(devices), code.trim())
        .run();

      return send({ ok: true, msg: '登录成功并绑定当前设备', devicesCount: devices.length });
    }

    // 2. 退出登录（释放设备名额）
    if (url.pathname === '/api/logout' && request.method === 'POST') {
      const { code, deviceId } = await request.json();
      if (!code || !deviceId) {
        return send({ ok: false, msg: '缺少参数' }, 400);
      }

      const row = await env.DB.prepare('SELECT active_devices FROM licenses WHERE code = ?')
        .bind(code.trim())
        .first();

      if (row) {
        let devices = [];
        try {
          devices = JSON.parse(row.active_devices || '[]');
        } catch (e) {
          devices = [];
        }
        devices = devices.filter(d => d !== deviceId);
        await env.DB.prepare('UPDATE licenses SET active_devices = ? WHERE code = ?')
          .bind(JSON.stringify(devices), code.trim())
          .run();
      }
      return send({ ok: true, msg: '设备已成功解绑退出' });
    }

    // 3. 强制重置设备（踢出其他设备，仅保留当前设备）
    if (url.pathname === '/api/force-reset-devices' && request.method === 'POST') {
      const { code, deviceId } = await request.json();
      if (!code || !deviceId) {
        return send({ ok: false, msg: '缺少参数' }, 400);
      }

      const row = await env.DB.prepare('SELECT * FROM licenses WHERE code = ?')
        .bind(code.trim())
        .first();

      if (!row) {
        return send({ ok: false, msg: '激活码无效' }, 404);
      }

      const newDevices = [deviceId];
      await env.DB.prepare('UPDATE licenses SET active_devices = ? WHERE code = ?')
        .bind(JSON.stringify(newDevices), code.trim())
        .run();

      return send({ ok: true, msg: '已强制清空其他旧设备，当前设备已成功绑定' });
    }

    // 4. 上传云端存档（分片事务写入）
    if (url.pathname === '/api/save/upload' && request.method === 'POST') {
      const body = await request.json();
      const { code, deviceId } = body;
      if (!code || body.saveData === undefined || body.saveData === null) {
        return send({ ok: false, code: 'BAD_REQUEST', msg: '缺少必要参数' }, 400);
      }

      const denied = await authorize(code, deviceId);
      if (denied) return denied;

      // 前端编码：'gzip-base64'（推荐）/ 'base64'（降级）/ 'raw'（旧版前端）
      // 三者对外语义不同，但内部一律规整为纯 ASCII base64 文本再切片，
      // 避免按 UTF-16 code unit 切断中文或 emoji 造成存档损坏。
      const encoding = (body.encoding === 'gzip-base64' || body.encoding === 'base64')
        ? body.encoding : 'raw';
      const payload = typeof body.saveData === 'string' ? body.saveData : JSON.stringify(body.saveData);
      const storedText = encoding === 'raw'
        ? bytesToB64(new TextEncoder().encode(payload))
        : payload;

      if (storedText.length === 0) {
        return send({ ok: false, code: 'BAD_REQUEST', msg: '存档内容为空，未上传' }, 400);
      }
      if (storedText.length > MAX_PAYLOAD) {
        return send({
          ok: false,
          code: 'PAYLOAD_TOO_LARGE',
          msg: `存档体积 ${(storedText.length / 1048576).toFixed(1)}MB 已超出云端上限 15MB，请先用「导出本地存档」备份并清理历史数据`
        }, 413);
      }

      const parts = [];
      for (let i = 0; i < storedText.length; i += CHUNK_SIZE) {
        parts.push(storedText.slice(i, i + CHUNK_SIZE));
      }

      await ensureSaveSchema(env.DB);

      // 删旧片 + 写新片 + 更新元数据 + 清理旧版单字段存档，一次 batch 事务完成
      const statements = [
        env.DB.prepare('DELETE FROM user_save_chunks WHERE code = ?').bind(code.trim()),
        ...parts.map((part, idx) => env.DB.prepare(
          'INSERT INTO user_save_chunks (code, idx, chunk) VALUES (?, ?, ?)'
        ).bind(code.trim(), idx, part)),
        env.DB.prepare(`
          INSERT INTO user_save_meta (code, encoding, stored_encoding, size, chunks, updated_at)
          VALUES (?, ?, 'base64', ?, ?, CURRENT_TIMESTAMP)
          ON CONFLICT(code) DO UPDATE SET
            encoding = excluded.encoding,
            stored_encoding = excluded.stored_encoding,
            size = excluded.size,
            chunks = excluded.chunks,
            updated_at = CURRENT_TIMESTAMP
        `).bind(code.trim(), encoding, storedText.length, parts.length),
        env.DB.prepare('DELETE FROM user_saves WHERE code = ?').bind(code.trim())
      ];
      await env.DB.batch(statements);

      return send({
        ok: true,
        msg: '存档已成功同步至云端',
        time: new Date().toISOString(),
        size: storedText.length,
        chunks: parts.length,
        encoding
      });
    }

    // 5. 下载云端存档（分片拼接 + 旧版回退）
    if (url.pathname === '/api/save/download' && request.method === 'POST') {
      const { code, deviceId } = await request.json();
      if (!code) {
        return send({ ok: false, code: 'BAD_REQUEST', msg: '缺少必要参数' }, 400);
      }

      const denied = await authorize(code, deviceId);
      if (denied) return denied;

      await ensureSaveSchema(env.DB);

      const meta = await env.DB.prepare('SELECT * FROM user_save_meta WHERE code = ?')
        .bind(code.trim())
        .first();

      let payload;
      let encoding = 'raw';
      let updatedAt = null;
      let chunks = 0;

      if (meta && meta.chunks > 0) {
        const rs = await env.DB.prepare(
          'SELECT idx, chunk FROM user_save_chunks WHERE code = ? ORDER BY idx ASC'
        ).bind(code.trim()).all();
        const rows = (rs && rs.results) || [];
        if (rows.length !== meta.chunks) {
          return send({
            ok: false,
            code: 'SAVE_CORRUPT',
            msg: '云端存档分片不完整，请重新上传一次；如需找回旧档请联系管理员'
          }, 500);
        }
        const stored = rows.map(r => r.chunk).join('');
        const enc = meta.encoding || 'raw';
        // raw 是内部 base64(utf8(原始JSON))，需要还原；其余编码本身就是 ASCII base64
        payload = enc === 'raw'
          ? new TextDecoder().decode(b64ToBytes(stored))
          : stored;
        encoding = enc;
        updatedAt = meta.updated_at;
        chunks = rows.length;
      } else {
        // 兼容旧版 user_saves 单字段存档
        const saveRow = await env.DB.prepare('SELECT save_data, updated_at FROM user_saves WHERE code = ?')
          .bind(code.trim())
          .first();
        if (!saveRow || !saveRow.save_data) {
          return send({ ok: false, msg: '云端暂无此账号的历史存档' }, 404);
        }
        payload = saveRow.save_data;
        updatedAt = saveRow.updated_at;
      }

      return send({
        ok: true,
        saveData: payload,
        encoding,
        updatedAt,
        size: payload.length,
        chunks
      });
    }

    // 未匹配到 API 路由时，交还给静态网页资源处理
    return context.next();
  } catch (err) {
    // 结构化日志（不向客户端泄漏堆栈与内部细节）
    const raw = String((err && err.message) || err);
    const requestId = (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID() : String(Date.now());
    console.error(JSON.stringify({ level: 'error', requestId, path: url.pathname, error: raw }));

    if (/SQLITE_TOOBIG|string or blob too big|too big/i.test(raw)) {
      return send({
        ok: false,
        code: 'PAYLOAD_TOO_LARGE',
        msg: '存档体积超出云端单条写入上限，请更新到最新版本后重试',
        requestId
      }, 413);
    }
    return send({
      ok: false,
      code: 'SERVER_ERROR',
      msg: '云端服务暂时不可用，请稍后重试',
      requestId
    }, 500);
  }
}
