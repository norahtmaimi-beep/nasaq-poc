/**
 * نسق — خادم إثبات تقني (PoC) v3
 * ------------------------------------------------------------------
 * إضافة عن v2: طبقة دلالية (Semantic Layer) حقيقية لمحرك BI، مو مجرد
 * استعلام SQL مكتوب مرة وحدة. المقاييس (measures) والأبعاد (dimensions)
 * تُعرَّف مرة وحدة في SALES_MEASURES / SALES_DIMENSIONS، ودالة
 * queryMeasures() تبني الاستعلام ديناميكياً حسب أي مقياس/بُعد يُطلب —
 * هذا نفس مبدأ أدوات مثل Cube.dev اللي رشّحناها بالخطة المعمارية، لكن
 * بأبسط صورة ممكنة تثبت الفكرة. كل مستأجر عنده لوحة KPI حقيقية (مو أرقام
 * وهمية "—") ورسمين بيانيين (اتجاه المبيعات + المبيعات حسب الفئة) مبنيين
 * كـ SVG مباشر من نتائج الاستعلام، بدون أي مكتبة رسوم خارجية.
 *
 * الفرق عن v1: هذا الإصدار حقيقي على مستويين كان v1 يتحايل عليهما بصراحة:
 *
 *   1) التخزين: بدل Map في الذاكرة (يُمسح عند كل إعادة تشغيل)، الآن
 *      Postgres حقيقي على Render. عند الإقلاع، الخادم ينشئ الجداول
 *      تلقائياً لو ما كانت موجودة (migrate()) ويزرع المستأجرين الثلاثة
 *      التجريبيين وبيانات مبيعات تجريبية لهم — بدون أي أداة SQL يدوية.
 *
 *   2) المصادقة: بدل "أي شخص يسجّل مستأجر تجريبي بدون حساب"، الآن فيه
 *      تسجيل حساب حقيقي بكلمة مرور (مُجزّأة بـ scrypt + ملح عشوائي —
 *      لا شيء نص صريح يُخزَّن أبداً)، ودخول يُصدر توكن جلسة موقّع
 *      (HMAC-SHA256) — بدون جدول جلسات، التوقيع نفسه هو إثبات الصلاحية.
 *      إضافة مستأجر جديد أو عملية بيع جديدة يتطلب حساباً مسجَّلاً ومالكاً
 *      فعلياً لذلك المستأجر (owner_user_id) — مو أي مستخدم مسجّل دخول.
 *
 * لا يزال هذا PoC: بدون تأكيد بريد، بدون استرجاع كلمة مرور، بدون حدود
 * معدل طلبات (rate limiting). هذا مقصود — نفس فلسفة v1: أثبت أن الآلية
 * الأساسية تعمل حقيقةً قبل الاستثمار في طبقات الإنتاج الكاملة.
 *
 * تشغيل: node Server.js  (يحتاج DATABASE_URL و SESSION_SECRET في البيئة)
 */

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');
const { Pool } = require('pg');
const ExcelJS = require('exceljs');

const PORT = process.env.PORT || 4000;
const ROOT_DOMAIN = 'nasaq-platform.com';
// ملاحظة مهمة: سجل الـ DNS المضاف حالياً هو CNAME "*.nasaq-platform.com" فقط
// (wildcard) — وهذا لا يغطي النطاق الجذر العاري (nasaq-platform.com بدون أي
// نطاق فرعي)، لأن Wildcard CNAME لا يشمل الـ apex بحسب معيار DNS. لذا صفحات
// التطبيق (تسجيل/دخول/لوحة) تُخدَّم من نطاق فرعي مضمون الوصول: app.، وليس
// من الجذر العاري مباشرة.
const APP_HOST = 'app.' + ROOT_DOMAIN;
const SESSION_SECRET = process.env.SESSION_SECRET || 'dev-only-insecure-secret-change-me';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 أيام
const IS_PROD = !!process.env.RENDER;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false,
});

// ---------------------------------------------------------------------
// طبقة قاعدة البيانات
// ---------------------------------------------------------------------
async function migrate() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS tenants (
      hostname TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      primary_color TEXT NOT NULL,
      accent_color TEXT NOT NULL,
      owner_user_id INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sales (
      id SERIAL PRIMARY KEY,
      tenant_hostname TEXT NOT NULL REFERENCES tenants(hostname),
      occurred_on DATE NOT NULL,
      category TEXT NOT NULL,
      customer_name TEXT NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      created_at TIMESTAMPTZ DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS employees (
      id SERIAL PRIMARY KEY,
      tenant_hostname TEXT NOT NULL REFERENCES tenants(hostname),
      full_name TEXT NOT NULL,
      position TEXT NOT NULL DEFAULT '',
      department TEXT NOT NULL DEFAULT '',
      manager_email TEXT NOT NULL DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT now()
    );
  `);
  // على نشر سابق لهذا العمود — إضافته لو الجدول كان موجوداً قبل هذا التغيير
  await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS manager_email TEXT NOT NULL DEFAULT '';`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS evaluations (
      id SERIAL PRIMARY KEY,
      employee_id INTEGER NOT NULL REFERENCES employees(id),
      tenant_hostname TEXT NOT NULL REFERENCES tenants(hostname),
      eval_month DATE NOT NULL,
      quality_score INTEGER NOT NULL CHECK (quality_score BETWEEN 1 AND 5),
      productivity_score INTEGER NOT NULL CHECK (productivity_score BETWEEN 1 AND 5),
      punctuality_score INTEGER NOT NULL CHECK (punctuality_score BETWEEN 1 AND 5),
      teamwork_score INTEGER NOT NULL CHECK (teamwork_score BETWEEN 1 AND 5),
      initiative_score INTEGER NOT NULL CHECK (initiative_score BETWEEN 1 AND 5),
      overall_score NUMERIC(3,2) NOT NULL,
      comments TEXT NOT NULL DEFAULT '',
      evaluator_email TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT now(),
      UNIQUE (employee_id, eval_month)
    );
  `);
  const seed = [
    ['shorooq.' + ROOT_DOMAIN, 'شركة شروق التجارية', '#286140', '#B58500'],
    ['nova.' + ROOT_DOMAIN, 'Nova Logistics', '#B58500', '#1B365D'],
    ['amal.' + ROOT_DOMAIN, 'جمعية أمل الخيرية', '#1B365D', '#6BCABA'],
  ];
  for (const [hostname, name, primary, accent] of seed) {
    await pool.query(
      `INSERT INTO tenants (hostname, name, primary_color, accent_color)
       VALUES ($1,$2,$3,$4) ON CONFLICT (hostname) DO NOTHING`,
      [hostname, name, primary, accent]
    );
  }
  await seedSalesIfEmpty();
  console.log('DB migrated + seeded.');
}

// يزرع بيانات مبيعات تجريبية واقعية (14 يوم × 3 فئات) لكل مستأجر تجريبي —
// فقط إذا ما كان عنده أي صف مبيعات بعد (idempotent، آمن يتكرر كل إقلاع).
const DEMO_HOSTS = ['shorooq.' + ROOT_DOMAIN, 'nova.' + ROOT_DOMAIN, 'amal.' + ROOT_DOMAIN];
const DEMO_CATEGORIES = ['خدمات استشارية', 'اشتراكات', 'تدريب'];
async function seedSalesIfEmpty() {
  for (let t = 0; t < DEMO_HOSTS.length; t++) {
    const hostname = DEMO_HOSTS[t];
    const existing = await pool.query('SELECT 1 FROM sales WHERE tenant_hostname = $1 LIMIT 1', [hostname]);
    if (existing.rows.length) continue;
    const rows = [];
    for (let dayAgo = 13; dayAgo >= 0; dayAgo--) {
      const date = new Date(Date.now() - dayAgo * 86400000).toISOString().slice(0, 10);
      const dealsToday = 1 + ((dayAgo + t) % 3); // 1-3 صفقات باليوم
      for (let k = 0; k < dealsToday; k++) {
        const catIndex = (dayAgo + k + t) % DEMO_CATEGORIES.length;
        const amount = 400 + (((dayAgo * 37) + (k * 53) + (t * 91)) % 22) * 85;
        const customer = `عميل ${((dayAgo + k + t) % 7) + 1}`;
        rows.push([hostname, date, DEMO_CATEGORIES[catIndex], customer, amount]);
      }
    }
    for (const row of rows) {
      await pool.query(
        `INSERT INTO sales (tenant_hostname, occurred_on, category, customer_name, amount) VALUES ($1,$2,$3,$4,$5)`,
        row
      );
    }
  }
}

// ---------------------------------------------------------------------
// الطبقة الدلالية (Semantic Layer) — مقاييس وأبعاد تُعرَّف مرة وحدة
// ---------------------------------------------------------------------
const SALES_MEASURES = {
  total_sales: { label: 'إجمالي المبيعات', sql: 'COALESCE(SUM(amount),0)::numeric', format: 'currency' },
  active_customers: { label: 'عملاء نشطون', sql: 'COUNT(DISTINCT customer_name)', format: 'integer' },
  avg_deal: { label: 'متوسط الصفقة', sql: 'COALESCE(AVG(amount),0)::numeric', format: 'currency' },
  deal_count: { label: 'عدد الصفقات', sql: 'COUNT(*)', format: 'integer' },
};
const SALES_DIMENSIONS = {
  day: { label: 'اليوم', sql: "to_char(occurred_on, 'YYYY-MM-DD')" },
  category: { label: 'الفئة', sql: 'category' },
};

// يبني وينفّذ استعلاماً حسب أي تركيبة مقاييس/بُعد يُطلب — هذا هو جوهر
// "الطبقة الدلالية": المقاييس مُعرَّفة مرة وحدة أعلاه، والاستعلام يُبنى
// ديناميكياً، بدل ما يتكرر SQL خام بكل مكان يحتاج رقماً.
async function queryMeasures(tenantHostname, measureKeys, dimensionKey, opts = {}) {
  const measureSql = measureKeys.map((k) => `${SALES_MEASURES[k].sql} AS ${k}`).join(', ');
  const params = [tenantHostname];
  let sql;
  if (dimensionKey) {
    const dimSql = SALES_DIMENSIONS[dimensionKey].sql;
    let where = 'tenant_hostname = $1';
    if (opts.since) { params.push(opts.since); where += ` AND occurred_on >= $${params.length}`; }
    sql = `SELECT ${dimSql} AS dim, ${measureSql} FROM sales WHERE ${where} GROUP BY dim ORDER BY dim`;
    const r = await pool.query(sql, params);
    return r.rows;
  }
  sql = `SELECT ${measureSql} FROM sales WHERE tenant_hostname = $1`;
  const r = await pool.query(sql, params);
  return r.rows[0];
}

// ---------------------------------------------------------------------
// تقييم الموظفين الشهري — معايير التقييم (5 معايير، كل واحد من 1 إلى 5)
// ---------------------------------------------------------------------
const EVAL_CRITERIA = [
  { key: 'quality', label: 'جودة العمل' },
  { key: 'productivity', label: 'الإنتاجية' },
  { key: 'punctuality', label: 'الالتزام بالمواعيد' },
  { key: 'teamwork', label: 'العمل الجماعي' },
  { key: 'initiative', label: 'المبادرة' },
];
function scoreLabel(v) {
  if (v >= 4.5) return 'ممتاز';
  if (v >= 3.5) return 'جيد جدًا';
  if (v >= 2.5) return 'جيد';
  if (v >= 1.5) return 'مقبول';
  return 'يحتاج تحسين';
}
async function listEmployees(tenantHostname) {
  const r = await pool.query('SELECT * FROM employees WHERE tenant_hostname = $1 ORDER BY created_at', [tenantHostname]);
  return r.rows;
}
async function findEmployee(tenantHostname, id) {
  const r = await pool.query('SELECT * FROM employees WHERE id = $1 AND tenant_hostname = $2', [id, tenantHostname]);
  return r.rows[0] || null;
}
async function listEvaluations(employeeId) {
  const r = await pool.query(
    `SELECT *, to_char(eval_month, 'YYYY-MM') AS month_label FROM evaluations WHERE employee_id = $1 ORDER BY eval_month`,
    [employeeId]
  );
  return r.rows;
}
// آخر تقييم لكل موظف بمستأجر معيّن — استعلام واحد بدل استعلام لكل موظف
async function latestEvaluationsByTenant(tenantHostname) {
  const r = await pool.query(
    `SELECT DISTINCT ON (employee_id) *, to_char(eval_month, 'YYYY-MM') AS month_label FROM evaluations WHERE tenant_hostname = $1 ORDER BY employee_id, eval_month DESC`,
    [tenantHostname]
  );
  const map = new Map();
  for (const row of r.rows) map.set(row.employee_id, row);
  return map;
}
// إضافة تقييم شهر جديد، أو تحديثه لو المُقيِّم عدّل نفس الشهر مرة ثانية
async function upsertEvaluation(employeeId, tenantHostname, evalMonth, scores, comments, evaluatorEmail) {
  const overall = Math.round(
    ((scores.quality + scores.productivity + scores.punctuality + scores.teamwork + scores.initiative) / 5) * 100
  ) / 100;
  await pool.query(
    `INSERT INTO evaluations
       (employee_id, tenant_hostname, eval_month, quality_score, productivity_score, punctuality_score, teamwork_score, initiative_score, overall_score, comments, evaluator_email)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
     ON CONFLICT (employee_id, eval_month) DO UPDATE SET
       quality_score = EXCLUDED.quality_score,
       productivity_score = EXCLUDED.productivity_score,
       punctuality_score = EXCLUDED.punctuality_score,
       teamwork_score = EXCLUDED.teamwork_score,
       initiative_score = EXCLUDED.initiative_score,
       overall_score = EXCLUDED.overall_score,
       comments = EXCLUDED.comments,
       evaluator_email = EXCLUDED.evaluator_email`,
    [employeeId, tenantHostname, evalMonth, scores.quality, scores.productivity, scores.punctuality, scores.teamwork, scores.initiative, overall, comments, evaluatorEmail]
  );
  return overall;
}

// صلاحية الوصول لموظف: إما مالك المستأجر، أو المدير المباشر المعيَّن له
// (بالبريد الإلكتروني — المدير المباشر ما يحتاج يكون هو من أنشأ المستأجر).
function canAccessEmployee(tenant, employee, session) {
  if (!session) return false;
  if (tenant.owner_user_id === session.uid) return true;
  return !!employee.manager_email && employee.manager_email === session.email;
}
// الموظفون اللي ما لهم تقييم لشهر معيّن بعد — أساس تنبيه "تقييمات ناقصة"
async function missingEvaluationsForTenant(tenantHostname, month) {
  const r = await pool.query(
    `SELECT emp.id, emp.full_name FROM employees emp
     WHERE emp.tenant_hostname = $1
       AND NOT EXISTS (
         SELECT 1 FROM evaluations e WHERE e.employee_id = emp.id AND to_char(e.eval_month, 'YYYY-MM') = $2
       )
     ORDER BY emp.full_name`,
    [tenantHostname, month]
  );
  return r.rows;
}
// كل الموظفين اللي مُعيَّن لهم هذا البريد كمدير مباشر، عبر كل المستأجرين،
// مع آخر تقييم لكل واحد (لصفحة "فريقي").
async function listManagedEmployees(email) {
  const r = await pool.query(
    `SELECT emp.*, t.name AS tenant_name, ev.overall_score, ev.month_label
     FROM employees emp
     JOIN tenants t ON t.hostname = emp.tenant_hostname
     LEFT JOIN LATERAL (
       SELECT overall_score, to_char(eval_month, 'YYYY-MM') AS month_label
       FROM evaluations e WHERE e.employee_id = emp.id ORDER BY eval_month DESC LIMIT 1
     ) ev ON true
     WHERE emp.manager_email = $1
     ORDER BY t.name, emp.full_name`,
    [email]
  );
  return r.rows;
}
async function setEmployeeManager(tenantHostname, employeeId, managerEmail) {
  await pool.query(
    'UPDATE employees SET manager_email = $1 WHERE id = $2 AND tenant_hostname = $3',
    [managerEmail, employeeId, tenantHostname]
  );
}
// متوسط التقييم الإجمالي لكل موظف / لكل قسم، عبر كل الأشهر — لمقارنة الأداء
async function compareByEmployee(tenantHostname) {
  const r = await pool.query(
    `SELECT emp.full_name AS dim, AVG(e.overall_score)::numeric AS value, COUNT(*) AS n
     FROM evaluations e JOIN employees emp ON emp.id = e.employee_id
     WHERE e.tenant_hostname = $1
     GROUP BY emp.full_name
     ORDER BY value DESC`,
    [tenantHostname]
  );
  return r.rows;
}
async function compareByDepartment(tenantHostname) {
  const r = await pool.query(
    `SELECT COALESCE(NULLIF(emp.department, ''), 'غير محدد') AS dim, AVG(e.overall_score)::numeric AS value, COUNT(*) AS n
     FROM evaluations e JOIN employees emp ON emp.id = e.employee_id
     WHERE e.tenant_hostname = $1
     GROUP BY dim
     ORDER BY value DESC`,
    [tenantHostname]
  );
  return r.rows;
}

// يبني ملف Excel (xlsx) من صفوف تقييمات مُنضمّة مع بيانات الموظف — يُستخدم
// لتصدير كل تقييمات مستأجر أو سجلّ موظف واحد بنفس الأعمدة.
async function evaluationsToWorkbookBuffer(rows) {
  const wb = new ExcelJS.Workbook();
  const sheet = wb.addWorksheet('التقييمات', { views: [{ rightToLeft: true, state: 'frozen', ySplit: 1 }] });
  sheet.columns = [
    { header: 'اسم الموظف', key: 'full_name', width: 22 },
    { header: 'المسمى الوظيفي', key: 'position', width: 18 },
    { header: 'القسم', key: 'department', width: 16 },
    { header: 'الشهر', key: 'month', width: 10 },
    { header: 'جودة العمل', key: 'quality', width: 12 },
    { header: 'الإنتاجية', key: 'productivity', width: 12 },
    { header: 'الالتزام بالمواعيد', key: 'punctuality', width: 16 },
    { header: 'العمل الجماعي', key: 'teamwork', width: 14 },
    { header: 'المبادرة', key: 'initiative', width: 12 },
    { header: 'التقييم الإجمالي', key: 'overall', width: 14 },
    { header: 'التصنيف', key: 'label', width: 12 },
    { header: 'ملاحظات', key: 'comments', width: 32 },
    { header: 'المُقيِّم', key: 'evaluator', width: 24 },
  ];
  for (const row of rows) {
    sheet.addRow({
      full_name: row.full_name,
      position: row.position || '',
      department: row.department || '',
      month: row.month_label,
      quality: row.quality_score,
      productivity: row.productivity_score,
      punctuality: row.punctuality_score,
      teamwork: row.teamwork_score,
      initiative: row.initiative_score,
      overall: Number(row.overall_score),
      label: scoreLabel(Number(row.overall_score)),
      comments: row.comments || '',
      evaluator: row.evaluator_email,
    });
  }
  const header = sheet.getRow(1);
  header.font = { bold: true };
  header.alignment = { horizontal: 'center', vertical: 'middle' };
  return wb.xlsx.writeBuffer();
}

async function findTenantByHost(hostname) {
  const r = await pool.query('SELECT * FROM tenants WHERE hostname = $1', [hostname]);
  return r.rows[0] || null;
}
async function listTenants() {
  const r = await pool.query('SELECT hostname, name, primary_color, accent_color, created_at FROM tenants ORDER BY created_at');
  return r.rows;
}
async function findUserByEmail(email) {
  const r = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
  return r.rows[0] || null;
}

// ---------------------------------------------------------------------
// تجزئة كلمات المرور (scrypt — مدمج في Node، بدون أي حزمة إضافية)
// ---------------------------------------------------------------------
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash, salt };
}
function verifyPassword(password, salt, hash) {
  const check = crypto.scryptSync(password, salt, 64).toString('hex');
  const a = Buffer.from(check, 'hex');
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------
// توكن جلسة موقّع (HMAC-SHA256) — بلا جدول جلسات
// ---------------------------------------------------------------------
function b64url(buf) { return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function fromB64url(str) { return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64'); }

function signSession(payloadObj) {
  const payload = b64url(Buffer.from(JSON.stringify(payloadObj)));
  const sig = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  return `${payload}.${sig}`;
}
function verifySession(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = b64url(crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest());
  const a = Buffer.from(sig || '');
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(fromB64url(payload).toString());
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}
function getSessionFromReq(req) {
  const auth = req.headers['authorization'];
  if (auth && auth.startsWith('Bearer ')) return verifySession(auth.slice(7));
  const cookieHeader = req.headers['cookie'] || '';
  const m = cookieHeader.match(/(?:^|;\s*)nasaq_session=([^;]+)/);
  return m ? verifySession(decodeURIComponent(m[1])) : null;
}
function setSessionCookie(res, token) {
  const maxAge = Math.floor(SESSION_TTL_MS / 1000);
  const secure = IS_PROD ? '; Secure' : '';
  res.setHeader('Set-Cookie', `nasaq_session=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${maxAge}; SameSite=Lax${secure}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `nasaq_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax`);
}

// ---------------------------------------------------------------------
// أدوات مساعدة عامة
// ---------------------------------------------------------------------
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}
function normalizeHost(rawHost) {
  return String(rawHost || '').split(':')[0].trim().toLowerCase();
}
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; if (body.length > 20_000) req.destroy(); });
    req.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); } catch (e) { reject(e); }
    });
    req.on('error', reject);
  });
}
function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj, null, 2));
}

// ---------------------------------------------------------------------
// تنسيق الأرقام + رسوم SVG بسيطة (بدون أي مكتبة رسوم خارجية)
// اللوحة: التزمنا بلوحة dataviz الافتراضية المُتحقَّق منها للرسوم
// (وليس ألوان الهوية) لأن ألوان هوية نسق فشلت فحص إمكانية الوصول
// (contrast/CVD) عند استخدامها كألوان سلاسل بيانات — نفس القرار
// المُوثَّق في basaer-landing.html.
// ---------------------------------------------------------------------
function fmtNum(n) {
  const v = Math.round(Number(n) || 0);
  return v.toLocaleString('en-US');
}
function fmtCurrency(n) {
  return fmtNum(n) + ' ر.س';
}

function lineChartSvg(trend) {
  const W = 640, H = 200, padL = 8, padR = 8, padT = 28, padB = 24;
  const values = trend.map((d) => Number(d.total_sales) || 0);
  const n = values.length || 1;
  const max = Math.max(1, ...values);
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const x = (i) => padL + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const y = (v) => padT + plotH - (v / max) * plotH;
  const points = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
  const gridLines = [0, 0.5, 1].map((f) => {
    const gy = padT + plotH * (1 - f);
    return `<line x1="${padL}" y1="${gy.toFixed(1)}" x2="${W - padR}" y2="${gy.toFixed(1)}" stroke="#e1e0d9" stroke-width="1"/>`;
  }).join('');
  const lastI = n - 1;
  const lastX = x(lastI), lastY = y(values[lastI] || 0);
  const hoverDots = values.map((v, i) =>
    `<circle cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="9" fill="transparent"><title>${escapeHtml(trend[i].dim)}: ${fmtCurrency(v)}</title></circle>`
  ).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="اتجاه المبيعات آخر 14 يوم">
    ${gridLines}
    <line x1="${padL}" y1="${(padT + plotH).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH).toFixed(1)}" stroke="#c3c2b7" stroke-width="1"/>
    <polyline points="${points}" fill="none" stroke="#2a78d6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="${lastX.toFixed(1)}" cy="${lastY.toFixed(1)}" r="4" fill="#2a78d6"/>
    <text x="${lastX.toFixed(1)}" y="${(lastY - 12).toFixed(1)}" font-size="11" fill="#0b0b0b" text-anchor="middle">${fmtCurrency(values[lastI] || 0)}</text>
    ${hoverDots}
  </svg>`;
}

function barChartSvg(byCategory) {
  const COLORS = ['#2a78d6', '#eb6834', '#1baf7a'];
  const top = byCategory.slice(0, 3);
  const rest = byCategory.slice(3);
  const restTotal = rest.reduce((s, r) => s + (Number(r.total_sales) || 0), 0);
  const bars = restTotal > 0 ? [...top, { dim: 'أخرى', total_sales: restTotal }] : top;
  const W = 640, H = 200, padL = 8, padR = 8, padT = 28, padB = 36;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const n = Math.max(1, bars.length);
  const gap = 20;
  const barW = (plotW - gap * (n - 1)) / n;
  const max = Math.max(1, ...bars.map((b) => Number(b.total_sales) || 0));
  const parts = bars.map((b, i) => {
    const v = Number(b.total_sales) || 0;
    const bh = (v / max) * plotH;
    const bx = padL + i * (barW + gap);
    const by = padT + plotH - bh;
    const color = COLORS[i] || '#898781';
    return `<rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(bh, 1).toFixed(1)}" rx="4" fill="${color}"><title>${escapeHtml(b.dim)}: ${fmtCurrency(v)}</title></rect>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 8).toFixed(1)}" font-size="11" fill="#0b0b0b" text-anchor="middle">${fmtCurrency(v)}</text>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(padT + plotH + 18).toFixed(1)}" font-size="11" fill="#52514e" text-anchor="middle">${escapeHtml(b.dim)}</text>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="المبيعات حسب الفئة">
    <line x1="${padL}" y1="${(padT + plotH).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH).toFixed(1)}" stroke="#c3c2b7" stroke-width="1"/>
    ${parts}
  </svg>`;
}
// رسم اتجاه تقييم الأداء الشهري (0-5 ثابت، مو ديناميكي مثل المبيعات، لأن
// السلّم نفسه ثابت بكل الأشهر ويسهّل مقارنة موظف بغيره).
function scoreTrendSvg(evaluations) {
  const W = 640, H = 200, padL = 8, padR = 8, padT = 28, padB = 24;
  const values = evaluations.map((e) => Number(e.overall_score) || 0);
  const n = values.length || 1;
  const max = 5;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const x = (i) => padL + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const y = (v) => padT + plotH - (v / max) * plotH;
  const points = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ');
  const gridLines = [0, 0.5, 1].map((f) => {
    const gy = padT + plotH * (1 - f);
    return `<line x1="${padL}" y1="${gy.toFixed(1)}" x2="${W - padR}" y2="${gy.toFixed(1)}" stroke="#e1e0d9" stroke-width="1"/>`;
  }).join('');
  const lastI = n - 1;
  const lastX = x(lastI), lastY = y(values[lastI] || 0);
  const hoverDots = values.map((v, i) =>
    `<circle cx="${x(i).toFixed(1)}" cy="${y(v).toFixed(1)}" r="9" fill="transparent"><title>${escapeHtml(evaluations[i].month_label)}: ${v.toFixed(2)}</title></circle>`
  ).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="اتجاه تقييم الأداء الشهري">
    ${gridLines}
    <line x1="${padL}" y1="${(padT + plotH).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH).toFixed(1)}" stroke="#c3c2b7" stroke-width="1"/>
    <polyline points="${points}" fill="none" stroke="#2a78d6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="${lastX.toFixed(1)}" cy="${lastY.toFixed(1)}" r="4" fill="#2a78d6"/>
    <text x="${lastX.toFixed(1)}" y="${(lastY - 12).toFixed(1)}" font-size="11" fill="#0b0b0b" text-anchor="middle">${(values[lastI] || 0).toFixed(2)}</text>
    ${hoverDots}
  </svg>`;
}

// رسم تفصيلي لمعايير آخر تقييم — نفس المبدأ، سلّم ثابت 0-5
function criteriaBarSvg(latestEval) {
  const bars = EVAL_CRITERIA.map((c) => ({ dim: c.label, value: Number(latestEval[c.key + '_score']) || 0 }));
  const COLORS = ['#2a78d6', '#eb6834', '#1baf7a', '#a06cd5', '#d6a92a'];
  const W = 640, H = 200, padL = 8, padR = 8, padT = 28, padB = 36;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const n = bars.length;
  const gap = 16;
  const barW = (plotW - gap * (n - 1)) / n;
  const max = 5;
  const parts = bars.map((b, i) => {
    const bh = (b.value / max) * plotH;
    const bx = padL + i * (barW + gap);
    const by = padT + plotH - bh;
    const color = COLORS[i % COLORS.length];
    return `<rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(bh, 1).toFixed(1)}" rx="4" fill="${color}"><title>${escapeHtml(b.dim)}: ${b.value}</title></rect>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 8).toFixed(1)}" font-size="11" fill="#0b0b0b" text-anchor="middle">${b.value}</text>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(padT + plotH + 18).toFixed(1)}" font-size="11" fill="#52514e" text-anchor="middle">${escapeHtml(b.dim)}</text>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="تفاصيل معايير آخر تقييم">
    <line x1="${padL}" y1="${(padT + plotH).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH).toFixed(1)}" stroke="#c3c2b7" stroke-width="1"/>
    ${parts}
  </svg>`;
}

// رسم أعمدة عام لمقارنة قيم (0-5) عبر أبعاد ديناميكية العدد (موظفين أو
// أقسام) — نفس مبدأ criteriaBarSvg لكن بعدد أعمدة متغيّر وعرض يتمدد معه.
function comparisonBarSvg(rows, ariaLabel) {
  const bars = rows.map((r) => ({ dim: String(r.dim), value: Number(r.value) || 0 }));
  const COLORS = ['#2a78d6', '#eb6834', '#1baf7a', '#a06cd5', '#d6a92a', '#4fb0c6', '#c65b8f', '#7a8f3f'];
  const n = Math.max(1, bars.length);
  const W = Math.max(640, n * 64), H = 220, padL = 8, padR = 8, padT = 28, padB = 44;
  const plotW = W - padL - padR, plotH = H - padT - padB;
  const gap = 14;
  const barW = (plotW - gap * (n - 1)) / n;
  const max = 5;
  const truncate = (s) => (s.length > 12 ? s.slice(0, 11) + '…' : s);
  const parts = bars.map((b, i) => {
    const bh = (b.value / max) * plotH;
    const bx = padL + i * (barW + gap);
    const by = padT + plotH - bh;
    const color = COLORS[i % COLORS.length];
    return `<rect x="${bx.toFixed(1)}" y="${by.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(bh, 1).toFixed(1)}" rx="4" fill="${color}"><title>${escapeHtml(b.dim)}: ${b.value.toFixed(2)}</title></rect>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(by - 8).toFixed(1)}" font-size="11" fill="#0b0b0b" text-anchor="middle">${b.value.toFixed(2)}</text>
      <text x="${(bx + barW / 2).toFixed(1)}" y="${(padT + plotH + 18).toFixed(1)}" font-size="11" fill="#52514e" text-anchor="middle">${escapeHtml(truncate(b.dim))}</text>`;
  }).join('');
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="${escapeHtml(ariaLabel)}">
    <line x1="${padL}" y1="${(padT + plotH).toFixed(1)}" x2="${W - padR}" y2="${(padT + plotH).toFixed(1)}" stroke="#c3c2b7" stroke-width="1"/>
    ${parts}
  </svg>`;
}

function pageShell(title, bodyHtml) {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} · نسق</title>
<style>
  body{font-family:Segoe UI, Tahoma, sans-serif; background:#f9f9f7; margin:0; color:#0b0b0b;}
  .bar{background:#1B365D; color:#fff; padding:16px 24px; display:flex; justify-content:space-between; align-items:center;}
  .bar a{color:#fff; text-decoration:none; opacity:.9; font-size:14px; margin-inline-start:14px;}
  .wrap{max-width:420px; margin:40px auto; padding:0 20px;}
  .card{background:#fff; border:1px solid rgba(11,11,11,.08); border-radius:14px; padding:26px; box-shadow:0 8px 24px rgba(20,20,15,.06);}
  h1{font-size:20px; margin:0 0 18px;}
  label{display:block; font-size:13px; color:#52514e; margin:14px 0 6px;}
  input{width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid rgba(11,11,11,.15); font-size:14px;}
  button{margin-top:20px; width:100%; padding:12px; border:none; border-radius:8px; background:#286140; color:#fff; font-weight:700; cursor:pointer; font-size:14px;}
  .msg{margin-top:14px; font-size:13px; padding:10px; border-radius:8px; display:none;}
  .msg.ok{background:#e8f5ee; color:#1c5c39; display:block;}
  .msg.err{background:#fdeceb; color:#a12a24; display:block;}
  .foot{margin-top:16px; font-size:13px; text-align:center; color:#666;}
  .foot a{color:#286140;}
  table{width:100%; border-collapse:collapse; margin-top:10px;}
  td,th{padding:8px 6px; border-bottom:1px solid rgba(11,11,11,.08); font-size:13px; text-align:right;}
  code{direction:ltr; display:inline-block; background:#f2f2f4; padding:1px 6px; border-radius:6px; font-size:12px;}
</style></head>
<body>
  <div class="bar"><strong>نسق</strong><span><a href="/">الرئيسية</a><a href="/dashboard">لوحتي</a><a href="/my-team">فريقي</a><a href="/login">دخول</a><a href="/register">تسجيل</a></span></div>
  <div class="wrap">${bodyHtml}</div>
</body></html>`;
}

function registerPageHtml() {
  return pageShell('إنشاء حساب', `
  <div class="card">
    <h1>إنشاء حساب مشترك جديد</h1>
    <form id="f">
      <label>البريد الإلكتروني</label><input type="email" id="email" required>
      <label>كلمة المرور (8 أحرف على الأقل)</label><input type="password" id="password" minlength="8" required>
      <button type="submit">إنشاء الحساب</button>
    </form>
    <div class="msg" id="msg"></div>
    <div class="foot">عندك حساب؟ <a href="/login">سجّلي دخولك</a></div>
  </div>
  <script>
    document.getElementById('f').addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value;
      const password = document.getElementById('password').value;
      const msg = document.getElementById('msg');
      try {
        const r = await fetch('/api/auth/register', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email, password}) });
        const data = await r.json();
        if (r.ok) { msg.className='msg ok'; msg.textContent='تم إنشاء الحساب — يتم تحويلك للوحتك...'; setTimeout(()=>location.href='/dashboard', 800); }
        else { msg.className='msg err'; msg.textContent = data.error || 'صار خطأ'; }
      } catch { msg.className='msg err'; msg.textContent='تعذّر الاتصال بالخادم'; }
    });
  </script>`);
}

function loginPageHtml() {
  return pageShell('تسجيل الدخول', `
  <div class="card">
    <h1>تسجيل الدخول</h1>
    <form id="f">
      <label>البريد الإلكتروني</label><input type="email" id="email" required>
      <label>كلمة المرور</label><input type="password" id="password" required>
      <button type="submit">دخول</button>
    </form>
    <div class="msg" id="msg"></div>
    <div class="foot">ما عندك حساب؟ <a href="/register">أنشئي واحداً</a></div>
  </div>
  <script>
    document.getElementById('f').addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value;
      const password = document.getElementById('password').value;
      const msg = document.getElementById('msg');
      try {
        const r = await fetch('/api/auth/login', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({email, password}) });
        const data = await r.json();
        if (r.ok) { msg.className='msg ok'; msg.textContent='تم الدخول — يتم تحويلك...'; setTimeout(()=>location.href='/dashboard', 600); }
        else { msg.className='msg err'; msg.textContent = data.error || 'بيانات الدخول غير صحيحة'; }
      } catch { msg.className='msg err'; msg.textContent='تعذّر الاتصال بالخادم'; }
    });
  </script>`);
}

function dashboardPageHtml(user, tenants, missingCountMap) {
  const rows = tenants.map((t, i) => {
    const missing = missingCountMap.get(t.hostname) || 0;
    return `
    <div class="tcard">
      <div class="trow">
        <code>${escapeHtml(t.hostname)}</code>
        <span>
          <a href="https://${escapeHtml(t.hostname)}" target="_blank">فتح اللوحة العامة ↗</a>
          <a href="/tenants/${encodeURIComponent(t.hostname)}/employees">إدارة الموظفين وتقييم الأداء ↗</a>
          <a href="/tenants/${encodeURIComponent(t.hostname)}/compare">مقارنة الأداء ↗</a>
        </span>
      </div>
      <div class="sub" style="margin:2px 0 10px">${escapeHtml(t.name)}</div>
      ${missing > 0 ? `<div class="reminder">⏰ ${missing} موظف ينقصه تقييم شهر ${new Date().toISOString().slice(0, 7)} — <a href="/tenants/${encodeURIComponent(t.hostname)}/employees">أكملي التقييمات</a></div>` : ''}
      <form class="salef" data-host="${escapeHtml(t.hostname)}" style="display:flex; gap:8px; flex-wrap:wrap; align-items:flex-end;">
        <div style="flex:1; min-width:110px;"><label style="margin:0 0 4px">مبلغ (ر.س)</label><input type="number" min="1" step="0.01" class="amount" required></div>
        <div style="flex:1; min-width:110px;"><label style="margin:0 0 4px">الفئة</label><input class="category" placeholder="خدمات استشارية"></div>
        <div style="flex:1; min-width:110px;"><label style="margin:0 0 4px">العميل</label><input class="customer" placeholder="اسم العميل"></div>
        <button type="submit" style="margin:0; width:auto; padding:10px 16px;">إضافة عملية بيع</button>
      </form>
      <div class="msg salemsg"></div>
    </div>`;
  }).join('') || '<p class="sub">ما سجّلتِ أي مستأجر بعد.</p>';
  return pageShell('لوحتي', `
  <div class="card">
    <h1>أهلاً، ${escapeHtml(user.email)}</h1>
    <p class="sub">مستأجروك — لكل واحد نموذج سريع لإضافة عملية بيع حقيقية، تنعكس فوراً على لوحته العامة (KPI + رسوم بيانية) عبر الطبقة الدلالية.</p>
    ${rows}
    <form id="add" style="margin-top:10px; border-top:1px solid rgba(11,11,11,.08); padding-top:18px;">
      <label>نطاق فرعي جديد (بالإنجليزي، بدون مسافات)</label><input id="sub" required pattern="[a-z0-9-]+">
      <label>اسم الجهة</label><input id="name" required>
      <label>اللون الأساسي</label><input id="primary" type="color" value="#286140">
      <label>اللون الثانوي</label><input id="accent" type="color" value="#B58500">
      <button type="submit">تسجيل مستأجر جديد</button>
    </form>
    <div class="msg" id="msg"></div>
    <div class="foot"><a href="#" id="logout">تسجيل الخروج</a></div>
  </div>
  <style>.tcard{border:1px solid rgba(11,11,11,.08); border-radius:10px; padding:14px; margin-bottom:12px;} .trow{display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px;} .trow a{font-size:12px; color:#286140;} .reminder{background:#fff6e5; color:#8a5a00; border:1px solid #f0d28a; border-radius:8px; padding:8px 10px; font-size:12px; margin-bottom:10px;} .reminder a{color:#8a5a00; font-weight:700;}</style>
  <script>
    document.getElementById('add').addEventListener('submit', async (e) => {
      e.preventDefault();
      const body = { subdomain: document.getElementById('sub').value, name: document.getElementById('name').value, primary: document.getElementById('primary').value, accent: document.getElementById('accent').value };
      const msg = document.getElementById('msg');
      const r = await fetch('/api/tenants', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) });
      const data = await r.json();
      if (r.ok) { msg.className='msg ok'; msg.textContent='تم التسجيل — ' + data.liveUrl; setTimeout(()=>location.reload(), 900); }
      else { msg.className='msg err'; msg.textContent = data.error || 'صار خطأ'; }
    });
    document.getElementById('logout').addEventListener('click', async (e) => {
      e.preventDefault();
      await fetch('/api/auth/logout', { method:'POST' });
      location.href = '/login';
    });
    document.querySelectorAll('.salef').forEach((form) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const host = form.dataset.host;
        const amount = form.querySelector('.amount').value;
        const category = form.querySelector('.category').value || 'عام';
        const customer = form.querySelector('.customer').value || 'عميل';
        const msg = form.parentElement.querySelector('.salemsg');
        const r = await fetch('/api/tenants/' + encodeURIComponent(host) + '/sales', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ amount, category, customer })
        });
        const data = await r.json();
        msg.className = 'msg ' + (r.ok ? 'ok' : 'err');
        msg.textContent = r.ok ? 'تمت الإضافة — افتحي لوحة المستأجر العامة لتشوفيها بالرسم البياني' : (data.error || 'صار خطأ');
        if (r.ok) form.reset();
      });
    });
  </script>`);
}

function tenantDashboardHtml(hostname, tenant, kpis, trend, byCategory) {
  const name = escapeHtml(tenant.name);
  const hasData = Number(kpis.deal_count) > 0;
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8">
<title>${name} · نسق</title>
<style>
  body{font-family:Segoe UI, Tahoma, sans-serif; background:#f9f9f7; margin:0; color:#0b0b0b;}
  .bar{background:${tenant.primary_color}; color:#fff; padding:16px 24px; display:flex; justify-content:space-between; align-items:center;}
  .bar .host{font-family:Consolas, monospace; font-size:12px; opacity:.85; direction:ltr;}
  .wrap{max-width:720px; margin:32px auto; padding:0 20px;}
  .card{background:#fff; border:1px solid rgba(11,11,11,.08); border-radius:14px; padding:22px; box-shadow:0 8px 24px rgba(20,20,15,.06); margin-bottom:18px;}
  .badge{display:inline-block; background:${tenant.accent_color}22; color:${tenant.accent_color}; border:1px solid ${tenant.accent_color}55; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:700; margin-bottom:14px;}
  h1{margin:0 0 6px; font-size:22px;}
  h2{font-size:15px; margin:0 0 4px; color:#0b0b0b;}
  .sub{color:#52514e; font-size:12px; margin:0 0 12px;}
  .meta{color:#666; font-size:13px; margin-bottom:18px;}
  .kpi-row{display:grid; grid-template-columns:repeat(3,1fr); gap:10px;}
  .kpi{background:#f9f9f7; border-radius:10px; padding:14px; text-align:center;}
  .kpi b{display:block; font-size:20px;}
  .kpi span{font-size:12px; color:#52514e;}
  footer{max-width:720px; margin:20px auto 40px; padding:0 20px; color:#8a8a86; font-size:12px;}
</style></head>
<body>
  <div class="bar">
    <strong>نسق</strong>
    <span class="host">${escapeHtml(hostname)}</span>
  </div>
  <div class="wrap">
    <div class="card">
      <div class="badge">✓ تمّ التعرّف على المستأجر تلقائياً من اسم النطاق — من قاعدة بيانات حقيقية</div>
      <h1>لوحة ${name}</h1>
      <div class="meta">مُنشأ الحساب: ${escapeHtml(String(tenant.created_at).slice(0, 10))} · مساحة عمل معزولة بالكامل عن بقية المشتركين</div>
      <div class="kpi-row">
        <div class="kpi"><b>${fmtCurrency(kpis.total_sales)}</b><span>إجمالي المبيعات</span></div>
        <div class="kpi"><b>${fmtNum(kpis.active_customers)}</b><span>عملاء نشطون</span></div>
        <div class="kpi"><b>${fmtCurrency(kpis.avg_deal)}</b><span>متوسط الصفقة</span></div>
      </div>
    </div>
    ${hasData ? `
    <div class="card">
      <h2>اتجاه المبيعات — آخر 14 يوم</h2>
      <p class="sub">مجموع يومي، من طبقة دلالية حقيقية (measure: total_sales) فوق Postgres</p>
      ${lineChartSvg(trend)}
    </div>
    <div class="card">
      <h2>المبيعات حسب الفئة</h2>
      <p class="sub">نفس المقياس (total_sales) مُجمَّع على بُعد مختلف (category) — بدون أي استعلام جديد مكتوب يدوياً</p>
      ${barChartSvg(byCategory)}
    </div>` : `
    <div class="card">
      <p class="sub" style="margin:0">ما فيه بيانات مبيعات لهذا المستأجر بعد. صاحب الحساب يقدر يضيف عمليات بيع من <a href="https://${APP_HOST}/dashboard">لوحته</a>.</p>
    </div>`}
  </div>
  <footer>هذه بيانات إثبات تقني (PoC). الهوية (${tenant.primary_color} / ${tenant.accent_color}) قُرئت من صف المستأجر في Postgres المرتبط بـ ${escapeHtml(hostname)} فقط. الرسوم البيانية تستخدم لوحة ألوان محايدة مُتحقَّق منها لسهولة الوصول (عمى الألوان + التباين)، وليست ألوان الهوية — لأن الأخيرة فشلت هذا الفحص عند استخدامها كسلاسل بيانات.</footer>
</body></html>`;
}

function employeesPageHtml(hostname, tenant, employees, latestMap, missing) {
  const currentMonth = new Date().toISOString().slice(0, 7);
  const reminder = missing.length > 0 ? `
    <div class="reminder">⏰ تقييمات ناقصة لشهر ${currentMonth}: ${missing.map((m) =>
      `<a href="/tenants/${encodeURIComponent(hostname)}/employees/${m.id}">${escapeHtml(m.full_name)}</a>`
    ).join('، ')}</div>` : '';
  const rows = employees.map((emp) => {
    const latest = latestMap.get(emp.id);
    const badge = latest
      ? `<b>${Number(latest.overall_score).toFixed(2)}</b> <span class="sub">(${escapeHtml(scoreLabel(Number(latest.overall_score)))} · ${escapeHtml(latest.month_label)})</span>`
      : '<span class="sub">لا يوجد تقييم بعد</span>';
    return `<div class="tcard">
      <div class="trow">
        <strong>${escapeHtml(emp.full_name)}</strong>
        <a href="/tenants/${encodeURIComponent(hostname)}/employees/${emp.id}">فتح الملف ↗</a>
      </div>
      <div class="sub">${escapeHtml(emp.position || '')}${emp.department ? ' · ' + escapeHtml(emp.department) : ''}</div>
      <div style="margin-top:6px">${badge}</div>
      <form class="mgrf" data-id="${emp.id}" style="display:flex; gap:8px; align-items:flex-end; margin-top:8px;">
        <div style="flex:1; min-width:160px;"><label style="margin:0 0 4px">المدير المباشر (بريده الإلكتروني)</label><input type="email" class="mgremail" value="${escapeHtml(emp.manager_email || '')}" placeholder="manager@example.com"></div>
        <button type="submit" style="margin:0; width:auto; padding:8px 12px;">حفظ</button>
      </form>
      <div class="msg mgrmsg"></div>
    </div>`;
  }).join('') || '<p class="sub">ما فيه موظفين مسجَّلين بعد.</p>';
  return pageShell(`موظفو ${tenant.name}`, `
  <div class="card">
    <h1>موظفو ${escapeHtml(tenant.name)}</h1>
    <p class="sub">أضيفي موظفاً جديداً وقيّمي أداءه شهرياً حسب 5 معايير: ${EVAL_CRITERIA.map((c) => escapeHtml(c.label)).join('، ')}. تقدرين كذلك تعيّني مديراً مباشراً لكل موظف يقدر يشوف ملفه ويقيّمه من صفحة <a href="/my-team">فريقي</a> دون الحاجة يملك المستأجر.</p>
    ${reminder}
    <p>
      <a href="/api/tenants/${encodeURIComponent(hostname)}/employees/export.xlsx">⬇ تصدير كل التقييمات إلى Excel</a>
      · <a href="/tenants/${encodeURIComponent(hostname)}/compare">📊 مقارنة الأداء بين الموظفين والأقسام</a>
    </p>
    ${rows}
    <form id="addEmp" style="margin-top:14px; border-top:1px solid rgba(11,11,11,.08); padding-top:18px;">
      <label>الاسم الكامل</label><input id="fullName" required>
      <label>المسمى الوظيفي</label><input id="position">
      <label>القسم</label><input id="department">
      <label>بريد المدير المباشر (اختياري)</label><input id="managerEmail" type="email" placeholder="manager@example.com">
      <button type="submit">إضافة موظف</button>
    </form>
    <div class="msg" id="msg"></div>
    <div class="foot"><a href="/dashboard">رجوع للوحتي</a></div>
  </div>
  <style>.tcard{border:1px solid rgba(11,11,11,.08); border-radius:10px; padding:14px; margin-bottom:12px;} .trow{display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px;} .trow a{font-size:12px; color:#286140;} .reminder{background:#fff6e5; color:#8a5a00; border:1px solid #f0d28a; border-radius:8px; padding:8px 10px; font-size:12px; margin-bottom:14px;} .reminder a{color:#8a5a00; font-weight:700;}</style>
  <script>
    document.getElementById('addEmp').addEventListener('submit', async (e) => {
      e.preventDefault();
      const body = {
        full_name: document.getElementById('fullName').value,
        position: document.getElementById('position').value,
        department: document.getElementById('department').value,
        manager_email: document.getElementById('managerEmail').value,
      };
      const msg = document.getElementById('msg');
      const r = await fetch('/api/tenants/${hostname}/employees', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await r.json();
      if (r.ok) { msg.className = 'msg ok'; msg.textContent = 'تمت الإضافة'; setTimeout(() => location.reload(), 700); }
      else { msg.className = 'msg err'; msg.textContent = data.error || 'صار خطأ'; }
    });
    document.querySelectorAll('.mgrf').forEach((form) => {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const id = form.dataset.id;
        const manager_email = form.querySelector('.mgremail').value;
        const msg = form.parentElement.querySelector('.mgrmsg');
        const r = await fetch('/api/tenants/${hostname}/employees/' + id + '/manager', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ manager_email })
        });
        const data = await r.json();
        msg.className = 'msg ' + (r.ok ? 'ok' : 'err');
        msg.textContent = r.ok ? 'تم الحفظ' : (data.error || 'صار خطأ');
      });
    });
  </script>`);
}

function employeeDetailPageHtml(hostname, tenant, employee, evaluations, viewerIsOwner) {
  const latest = evaluations[evaluations.length - 1] || null;
  const historyRows = evaluations.slice().reverse().map((e) => `
    <tr>
      <td>${escapeHtml(e.month_label)}</td>
      <td>${Number(e.overall_score).toFixed(2)} — ${escapeHtml(scoreLabel(Number(e.overall_score)))}</td>
      <td>${escapeHtml(e.comments || '')}</td>
    </tr>`).join('') || '<tr><td colspan="3" class="sub">لا يوجد تقييمات بعد</td></tr>';
  const currentMonth = new Date().toISOString().slice(0, 7);
  const scoreInputs = EVAL_CRITERIA.map((c) => `
    <label>${escapeHtml(c.label)} (1-5)</label>
    <input type="number" min="1" max="5" step="1" class="score" data-key="${c.key}" required>`).join('');
  return pageShell(`${employee.full_name} · تقييم الأداء`, `
  <div class="card">
    <h1>${escapeHtml(employee.full_name)}</h1>
    <p class="sub">${escapeHtml(employee.position || '')}${employee.department ? ' · ' + escapeHtml(employee.department) : ''} — ${escapeHtml(tenant.name)}</p>
    ${latest ? `<div style="margin:10px 0"><b style="font-size:20px">${Number(latest.overall_score).toFixed(2)}</b> <span class="sub">آخر تقييم (${escapeHtml(scoreLabel(Number(latest.overall_score)))} · ${escapeHtml(latest.month_label)})</span></div>` : ''}
    ${evaluations.length > 0 ? `<p><a href="/api/tenants/${encodeURIComponent(hostname)}/employees/${employee.id}/evaluations/export.xlsx">⬇ تصدير سجلّ هذا الموظف إلى Excel</a></p>` : ''}
    <div class="foot" style="text-align:start;margin-top:0">${viewerIsOwner
      ? `<a href="/tenants/${encodeURIComponent(hostname)}/employees">رجوع لقائمة الموظفين</a>`
      : `<a href="/my-team">رجوع لفريقي</a>`}</div>
  </div>
  ${evaluations.length > 0 ? `
  <div class="card">
    <h2>اتجاه الأداء الشهري</h2>
    <p class="sub">المتوسط الإجمالي (من 5) عبر الأشهر</p>
    ${scoreTrendSvg(evaluations)}
  </div>
  <div class="card">
    <h2>تفاصيل آخر تقييم حسب المعيار</h2>
    ${criteriaBarSvg(latest)}
  </div>` : ''}
  <div class="card">
    <h2>سجلّ التقييمات</h2>
    <table>
      <thead><tr><th>الشهر</th><th>التقييم الإجمالي</th><th>ملاحظات</th></tr></thead>
      <tbody>${historyRows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2>تقييم شهر جديد</h2>
    <p class="sub">إرسال تقييم لنفس الشهر مرة ثانية يحدّث القيم السابقة بدل تكرارها.</p>
    <form id="evalForm">
      <label>الشهر</label><input type="month" id="month" value="${currentMonth}" required>
      ${scoreInputs}
      <label>ملاحظات</label><input id="comments" placeholder="اختياري">
      <button type="submit">حفظ التقييم</button>
    </form>
    <div class="msg" id="msg"></div>
  </div>
  <script>
    document.getElementById('evalForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const body = { month: document.getElementById('month').value, comments: document.getElementById('comments').value };
      document.querySelectorAll('.score').forEach((el) => { body[el.dataset.key] = Number(el.value); });
      const msg = document.getElementById('msg');
      const r = await fetch('/api/tenants/${hostname}/employees/${employee.id}/evaluations', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await r.json();
      if (r.ok) { msg.className = 'msg ok'; msg.textContent = 'تم حفظ التقييم — التقييم الإجمالي: ' + data.overall_score; setTimeout(() => location.reload(), 900); }
      else { msg.className = 'msg err'; msg.textContent = data.error || 'صار خطأ'; }
    });
  </script>`);
}

function myTeamPageHtml(session, employees) {
  const rows = employees.map((emp) => `
    <div class="tcard">
      <div class="trow">
        <strong>${escapeHtml(emp.full_name)}</strong>
        <a href="/tenants/${encodeURIComponent(emp.tenant_hostname)}/employees/${emp.id}">فتح الملف ↗</a>
      </div>
      <div class="sub">${escapeHtml(emp.position || '')}${emp.department ? ' · ' + escapeHtml(emp.department) : ''} — ${escapeHtml(emp.tenant_name)}</div>
      <div style="margin-top:6px">${emp.overall_score != null
        ? `<b>${Number(emp.overall_score).toFixed(2)}</b> <span class="sub">(${escapeHtml(scoreLabel(Number(emp.overall_score)))} · ${escapeHtml(emp.month_label)})</span>`
        : '<span class="sub">لا يوجد تقييم بعد</span>'}</div>
    </div>`).join('') || '<p class="sub">ما فيه أي موظف مُعيَّنة إدارته المباشرة لك حالياً. اطلبي من صاحب الحساب يضيف بريدك كمدير مباشر للموظف من صفحة إدارة الموظفين.</p>';
  return pageShell('فريقي', `
  <div class="card">
    <h1>فريقي</h1>
    <p class="sub">الموظفون اللي أنتِ مديرهم المباشر (بحسب بريدك ${escapeHtml(session.email)})، عبر كل المستأجرين. تقدرين تفتحي ملف أي واحد منهم وتقيّمي أداءه الشهري حتى لو ما كان حسابك هو صاحب المستأجر.</p>
    ${rows}
    <div class="foot"><a href="/dashboard">رجوع للوحتي</a></div>
  </div>
  <style>.tcard{border:1px solid rgba(11,11,11,.08); border-radius:10px; padding:14px; margin-bottom:12px;} .trow{display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px;} .trow a{font-size:12px; color:#286140;}</style>`);
}

function compareByHtml(hostname, tenant, byEmployee, byDepartment) {
  const CAP = 12;
  const hasData = byEmployee.length > 0;
  return pageShell(`مقارنة الأداء · ${tenant.name}`, `
  <div class="card">
    <h1>مقارنة الأداء — ${escapeHtml(tenant.name)}</h1>
    <p class="sub">متوسط التقييم الإجمالي (من 5) لكل موظف ولكل قسم، عبر كل الأشهر المُقيَّمة.</p>
    <div class="foot" style="text-align:start;margin-top:0"><a href="/tenants/${encodeURIComponent(hostname)}/employees">رجوع لقائمة الموظفين</a></div>
  </div>
  ${hasData ? `
  <div class="card">
    <h2>متوسط الأداء حسب الموظف</h2>
    ${byEmployee.length > CAP ? `<p class="sub">أعلى ${CAP} موظف من أصل ${byEmployee.length}</p>` : ''}
    ${comparisonBarSvg(byEmployee.slice(0, CAP), 'متوسط الأداء حسب الموظف')}
  </div>
  <div class="card">
    <h2>متوسط الأداء حسب القسم</h2>
    ${comparisonBarSvg(byDepartment, 'متوسط الأداء حسب القسم')}
  </div>` : `
  <div class="card">
    <p class="sub" style="margin:0">ما فيه تقييمات مسجَّلة بعد لهذا المستأجر — المقارنة تظهر بعد إضافة أول تقييم شهري.</p>
  </div>`}`);
}

function notProvisionedHtml(hostname) {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><title>دومين غير مُفعّل · نسق</title>
<style>body{font-family:Segoe UI,Tahoma,sans-serif;background:#f9f9f7;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;color:#0b0b0b;}
.box{text-align:center;max-width:420px;padding:28px;background:#fff;border-radius:14px;border:1px solid rgba(11,11,11,.08);box-shadow:0 8px 24px rgba(20,20,15,.06);}
code{direction:ltr;display:inline-block;background:#f2f2f4;padding:2px 8px;border-radius:6px;font-size:13px;}</style></head>
<body><div class="box">
  <h2>⚠ هذا النطاق غير مرتبط بأي مشترك</h2>
  <p><code>${escapeHtml(hostname)}</code></p>
  <p style="color:#666;font-size:14px">لو هذا نطاقك، سجّلي دخولك من <a href="/login">هنا</a> وأضيفي المستأجر من لوحتك.</p>
</div></body></html>`;
}

async function rootHtml() {
  const tenants = await listTenants();
  const rows = tenants.map((t) =>
    `<li><code>${escapeHtml(t.hostname)}</code> — ${escapeHtml(t.name)}</li>`).join('');
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="UTF-8"><title>نسق — بيئة الإثبات التقني</title>
<style>body{font-family:Segoe UI,Tahoma,sans-serif;background:#0d0d0d;color:#eee;padding:40px;line-height:1.8}
code{direction:ltr;display:inline-block;background:#1a1a19;padding:2px 8px;border-radius:6px;color:#8fd6b8}
a{color:#8fd6b8}</style></head>
<body>
  <h1>🟢 بيئة نسق للإثبات التقني — تعمل (v3: Postgres + مصادقة حقيقية + طبقة دلالية BI)</h1>
  <p>هذا هو النطاق الجذر (<code>${ROOT_DOMAIN}</code>). المستأجرون الحاليون:</p>
  <ul>${rows}</ul>
  <p>سجّلي حساباً جديداً وأضيفي مستأجرك الخاص من نطاق التطبيق:
  <a href="https://${APP_HOST}/register">https://${APP_HOST}/register</a> ثم
  <a href="https://${APP_HOST}/login">https://${APP_HOST}/login</a> ثم
  <a href="https://${APP_HOST}/dashboard">https://${APP_HOST}/dashboard</a>.</p>
</body></html>`;
}

// ---------------------------------------------------------------------
// الخادم
// ---------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  try {
    const hostname = normalizeHost(req.headers.host);
    const url = new URL(req.url, 'http://placeholder');
    const isAppHost = hostname === APP_HOST || hostname === ROOT_DOMAIN || hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '';

    // ---- API: تسجيل حساب جديد ----
    if (url.pathname === '/api/auth/register' && req.method === 'POST') {
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const email = String(data.email || '').trim().toLowerCase();
      const password = String(data.password || '');
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return sendJson(res, 400, { error: 'بريد إلكتروني غير صالح' });
      if (password.length < 8) return sendJson(res, 400, { error: 'كلمة المرور 8 أحرف على الأقل' });
      const existing = await findUserByEmail(email);
      if (existing) return sendJson(res, 409, { error: 'هذا البريد مسجَّل مسبقاً' });
      const { hash, salt } = hashPassword(password);
      const r = await pool.query('INSERT INTO users (email, password_hash, salt) VALUES ($1,$2,$3) RETURNING id, email', [email, hash, salt]);
      const user = r.rows[0];
      const token = signSession({ uid: user.id, email: user.email, exp: Date.now() + SESSION_TTL_MS });
      setSessionCookie(res, token);
      return sendJson(res, 201, { ok: true, token, user: { email: user.email } });
    }

    // ---- API: دخول ----
    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const email = String(data.email || '').trim().toLowerCase();
      const password = String(data.password || '');
      const user = await findUserByEmail(email);
      if (!user || !verifyPassword(password, user.salt, user.password_hash)) {
        return sendJson(res, 401, { error: 'البريد أو كلمة المرور غير صحيحة' });
      }
      const token = signSession({ uid: user.id, email: user.email, exp: Date.now() + SESSION_TTL_MS });
      setSessionCookie(res, token);
      return sendJson(res, 200, { ok: true, token, user: { email: user.email } });
    }

    // ---- API: خروج ----
    if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }

    // ---- API: من أنا ----
    if (url.pathname === '/api/me' && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'غير مسجّل دخول' });
      return sendJson(res, 200, { email: session.email });
    }

    // ---- API: تسجيل مستأجر جديد (يتطلب حساباً الآن) ----
    if (url.pathname === '/api/tenants' && req.method === 'POST') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const sub = String(data.subdomain || '').trim().toLowerCase().replace(/[^a-z0-9-]/g, '');
      if (!sub) return sendJson(res, 400, { error: 'subdomain مطلوب' });
      const RESERVED = new Set(['app', 'www', 'api', 'admin', 'mail', 'ftp']);
      if (RESERVED.has(sub)) return sendJson(res, 400, { error: 'هذا النطاق الفرعي محجوز، اختاري اسماً آخر' });
      const fullHost = `${sub}.${ROOT_DOMAIN}`;
      const existing = await findTenantByHost(fullHost);
      if (existing) return sendJson(res, 409, { error: 'هذا النطاق الفرعي مستخدم مسبقاً' });
      const name = String(data.name || sub).slice(0, 80);
      const primary = /^#[0-9a-fA-F]{6}$/.test(data.primary) ? data.primary : '#286140';
      const accent = /^#[0-9a-fA-F]{6}$/.test(data.accent) ? data.accent : '#B58500';
      await pool.query(
        `INSERT INTO tenants (hostname, name, primary_color, accent_color, owner_user_id) VALUES ($1,$2,$3,$4,$5)`,
        [fullHost, name, primary, accent, session.uid]
      );
      return sendJson(res, 201, { ok: true, liveUrl: `https://${fullHost}` });
    }

    // ---- API: قائمة المستأجرين (عامة) ----
    if (url.pathname === '/api/tenants' && req.method === 'GET') {
      const tenants = await listTenants();
      return sendJson(res, 200, tenants);
    }

    // ---- API: إضافة عملية بيع لمستأجر (يتطلب ملكية المستأجر) ----
    const salesMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/sales$/);
    if (salesMatch && req.method === 'POST') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = salesMatch[1];
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      if (tenant.owner_user_id !== session.uid) {
        return sendJson(res, 403, { error: tenant.owner_user_id ? 'هذا المستأجر ما هو حسابك' : 'هذا مستأجر تجريبي للعرض فقط، ما يقبل إضافات' });
      }
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const amount = Number(data.amount);
      if (!Number.isFinite(amount) || amount <= 0) return sendJson(res, 400, { error: 'المبلغ غير صالح' });
      const category = String(data.category || 'عام').slice(0, 60);
      const customer = String(data.customer || 'عميل').slice(0, 80);
      const occurredOn = /^\d{4}-\d{2}-\d{2}$/.test(data.date) ? data.date : new Date().toISOString().slice(0, 10);
      await pool.query(
        `INSERT INTO sales (tenant_hostname, occurred_on, category, customer_name, amount) VALUES ($1,$2,$3,$4,$5)`,
        [targetHost, occurredOn, category, customer, amount]
      );
      return sendJson(res, 201, { ok: true });
    }

    // ---- API: إضافة موظف لمستأجر (يتطلب ملكية المستأجر) ----
    const employeesCreateMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/employees$/);
    if (employeesCreateMatch && req.method === 'POST') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = employeesCreateMatch[1];
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      if (tenant.owner_user_id !== session.uid) return sendJson(res, 403, { error: 'هذا المستأجر ما هو حسابك' });
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const fullName = String(data.full_name || '').trim().slice(0, 120);
      if (!fullName) return sendJson(res, 400, { error: 'اسم الموظف مطلوب' });
      const position = String(data.position || '').trim().slice(0, 120);
      const department = String(data.department || '').trim().slice(0, 120);
      const managerEmail = String(data.manager_email || '').trim().toLowerCase().slice(0, 200);
      const r = await pool.query(
        `INSERT INTO employees (tenant_hostname, full_name, position, department, manager_email) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
        [targetHost, fullName, position, department, managerEmail]
      );
      return sendJson(res, 201, { ok: true, id: r.rows[0].id });
    }

    // ---- API: تعيين/تحديث بريد المدير المباشر لموظف (يتطلب ملكية المستأجر) ----
    const managerMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/employees\/(\d+)\/manager$/);
    if (managerMatch && req.method === 'POST') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = managerMatch[1];
      const employeeId = Number(managerMatch[2]);
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      if (tenant.owner_user_id !== session.uid) return sendJson(res, 403, { error: 'هذا المستأجر ما هو حسابك' });
      const employee = await findEmployee(targetHost, employeeId);
      if (!employee) return sendJson(res, 404, { error: 'الموظف غير موجود' });
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const managerEmail = String(data.manager_email || '').trim().toLowerCase().slice(0, 200);
      if (managerEmail && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(managerEmail)) {
        return sendJson(res, 400, { error: 'بريد إلكتروني غير صالح' });
      }
      await setEmployeeManager(targetHost, employeeId, managerEmail);
      return sendJson(res, 200, { ok: true });
    }

    // ---- API: حفظ تقييم شهري لموظف (إنشاء أو تحديث نفس الشهر) ----
    const evalMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/employees\/(\d+)\/evaluations$/);
    if (evalMatch && req.method === 'POST') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = evalMatch[1];
      const employeeId = Number(evalMatch[2]);
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      const employee = await findEmployee(targetHost, employeeId);
      if (!employee) return sendJson(res, 404, { error: 'الموظف غير موجود' });
      if (!canAccessEmployee(tenant, employee, session)) {
        return sendJson(res, 403, { error: 'ما عندك صلاحية تقييم هذا الموظف' });
      }
      const data = await readJsonBody(req).catch(() => null);
      if (!data) return sendJson(res, 400, { error: 'JSON غير صالح' });
      const month = /^\d{4}-\d{2}$/.test(data.month) ? data.month : new Date().toISOString().slice(0, 7);
      const evalMonth = `${month}-01`;
      const scores = {};
      for (const c of EVAL_CRITERIA) {
        const v = Number(data[c.key]);
        if (!Number.isInteger(v) || v < 1 || v > 5) {
          return sendJson(res, 400, { error: `قيمة "${c.label}" لازم تكون رقم صحيح من 1 إلى 5` });
        }
        scores[c.key] = v;
      }
      const comments = String(data.comments || '').slice(0, 2000);
      const overall = await upsertEvaluation(employeeId, targetHost, evalMonth, scores, comments, session.email);
      return sendJson(res, 201, { ok: true, overall_score: overall });
    }

    // ---- API: تصدير كل تقييمات مستأجر (كل الموظفين) إلى Excel ----
    const exportTenantMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/employees\/export\.xlsx$/);
    if (exportTenantMatch && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = exportTenantMatch[1];
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      if (tenant.owner_user_id !== session.uid) return sendJson(res, 403, { error: 'هذا المستأجر ما هو حسابك' });
      const r = await pool.query(
        `SELECT emp.full_name, emp.position, emp.department, to_char(e.eval_month, 'YYYY-MM') AS month_label,
                e.quality_score, e.productivity_score, e.punctuality_score, e.teamwork_score, e.initiative_score,
                e.overall_score, e.comments, e.evaluator_email
         FROM evaluations e JOIN employees emp ON emp.id = e.employee_id
         WHERE e.tenant_hostname = $1
         ORDER BY emp.full_name, e.eval_month`,
        [targetHost]
      );
      const buffer = await evaluationsToWorkbookBuffer(r.rows);
      res.writeHead(200, {
        'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'Content-Disposition': `attachment; filename="evaluations-${targetHost}.xlsx"`,
      });
      return res.end(buffer);
    }

    // ---- API: تصدير سجلّ تقييمات موظف واحد إلى Excel ----
    const exportEmployeeMatch = url.pathname.match(/^\/api\/tenants\/([a-z0-9.-]+)\/employees\/(\d+)\/evaluations\/export\.xlsx$/);
    if (exportEmployeeMatch && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) return sendJson(res, 401, { error: 'سجّلي دخولك أولاً' });
      const targetHost = exportEmployeeMatch[1];
      const employeeId = Number(exportEmployeeMatch[2]);
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) return sendJson(res, 404, { error: 'المستأجر غير موجود' });
      const employee = await findEmployee(targetHost, employeeId);
      if (!employee) return sendJson(res, 404, { error: 'الموظف غير موجود' });
      if (!canAccessEmployee(tenant, employee, session)) {
        return sendJson(res, 403, { error: 'ما عندك صلاحية على هذا الموظف' });
      }
      const r = await pool.query(
        `SELECT emp.full_name, emp.position, emp.department, to_char(e.eval_month, 'YYYY-MM') AS month_label,
                e.quality_score, e.productivity_score, e.punctuality_score, e.teamwork_score, e.initiative_score,
                e.overall_score, e.comments, e.evaluator_email
         FROM evaluations e JOIN employees emp ON emp.id = e.employee_id
         WHERE e.employee_id = $1
         ORDER BY e.eval_month`,
        [employeeId]
      );
      const buffer = await evaluationsToWorkbookBuffer(r.rows);
      res.writeHead(200, {
        'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'Content-Disposition': `attachment; filename="evaluations-employee-${employeeId}.xlsx"`,
      });
      return res.end(buffer);
    }

    // ---- صفحات التطبيق (على النطاق الجذر فقط) ----
    if (isAppHost && url.pathname === '/register' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(registerPageHtml());
    }
    if (isAppHost && url.pathname === '/login' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(loginPageHtml());
    }
    if (isAppHost && url.pathname === '/dashboard' && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
      const r = await pool.query('SELECT hostname, name FROM tenants WHERE owner_user_id = $1 ORDER BY created_at', [session.uid]);
      const currentMonth = new Date().toISOString().slice(0, 7);
      const missingCountMap = new Map();
      for (const t of r.rows) {
        const missing = await missingEvaluationsForTenant(t.hostname, currentMonth);
        missingCountMap.set(t.hostname, missing.length);
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(dashboardPageHtml({ email: session.email }, r.rows, missingCountMap));
    }

    // ---- صفحة "فريقي": الموظفون اللي أنا مديرهم المباشر، عبر كل المستأجرين ----
    if (isAppHost && url.pathname === '/my-team' && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
      const employees = await listManagedEmployees(session.email);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(myTeamPageHtml(session, employees));
    }

    // ---- صفحة موظفي مستأجر (تقييم الأداء الشهري، يتطلب ملكية المستأجر) ----
    const employeesPageMatch = url.pathname.match(/^\/tenants\/([a-z0-9.-]+)\/employees$/);
    if (isAppHost && employeesPageMatch && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
      const targetHost = employeesPageMatch[1];
      const tenant = await findTenantByHost(targetHost);
      if (!tenant || tenant.owner_user_id !== session.uid) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(notProvisionedHtml(targetHost));
      }
      const employees = await listEmployees(targetHost);
      const latestMap = await latestEvaluationsByTenant(targetHost);
      const currentMonth = new Date().toISOString().slice(0, 7);
      const missing = await missingEvaluationsForTenant(targetHost, currentMonth);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(employeesPageHtml(targetHost, tenant, employees, latestMap, missing));
    }

    // ---- صفحة مقارنة الأداء بين الموظفين والأقسام (يتطلب ملكية المستأجر) ----
    const compareMatch = url.pathname.match(/^\/tenants\/([a-z0-9.-]+)\/compare$/);
    if (isAppHost && compareMatch && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
      const targetHost = compareMatch[1];
      const tenant = await findTenantByHost(targetHost);
      if (!tenant || tenant.owner_user_id !== session.uid) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(notProvisionedHtml(targetHost));
      }
      const byEmployee = await compareByEmployee(targetHost);
      const byDepartment = await compareByDepartment(targetHost);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(compareByHtml(targetHost, tenant, byEmployee, byDepartment));
    }

    // ---- صفحة ملف موظف: سجلّ التقييمات + نموذج تقييم شهري جديد ----
    // (مالك المستأجر يقدر يوصل لأي موظف، والمدير المباشر يقدر يوصل لموظفه فقط)
    const employeeDetailMatch = url.pathname.match(/^\/tenants\/([a-z0-9.-]+)\/employees\/(\d+)$/);
    if (isAppHost && employeeDetailMatch && req.method === 'GET') {
      const session = getSessionFromReq(req);
      if (!session) { res.writeHead(302, { Location: '/login' }); return res.end(); }
      const targetHost = employeeDetailMatch[1];
      const employeeId = Number(employeeDetailMatch[2]);
      const tenant = await findTenantByHost(targetHost);
      if (!tenant) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(notProvisionedHtml(targetHost));
      }
      const employee = await findEmployee(targetHost, employeeId);
      if (!employee || !canAccessEmployee(tenant, employee, session)) {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(notProvisionedHtml(targetHost));
      }
      const evaluations = await listEvaluations(employeeId);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(employeeDetailPageHtml(targetHost, tenant, employee, evaluations, tenant.owner_user_id === session.uid));
    }

    // ---- التوجيه الرئيسي حسب اسم النطاق ----
    if (isAppHost) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(await rootHtml());
    }

    const tenant = await findTenantByHost(hostname);
    if (tenant) {
      const since = new Date(Date.now() - 13 * 86400000).toISOString().slice(0, 10);
      const kpis = await queryMeasures(hostname, ['total_sales', 'active_customers', 'avg_deal', 'deal_count'], null);
      const trendRaw = await queryMeasures(hostname, ['total_sales'], 'day', { since });
      // نكمل الأيام الناقصة بصفر عشان الرسم يغطي كل الـ14 يوم حتى لو ما فيه مبيعات ببعضها
      const trendByDay = new Map(trendRaw.map((r) => [r.dim, r]));
      const trend = [];
      for (let dayAgo = 13; dayAgo >= 0; dayAgo--) {
        const day = new Date(Date.now() - dayAgo * 86400000).toISOString().slice(0, 10);
        trend.push(trendByDay.get(day) || { dim: day, total_sales: 0 });
      }
      const byCategory = await queryMeasures(hostname, ['total_sales'], 'category');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(tenantDashboardHtml(hostname, tenant, kpis, trend, byCategory));
    }

    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(notProvisionedHtml(hostname));
  } catch (err) {
    console.error('Request error:', err);
    res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'خطأ داخلي في الخادم' }));
  }
});

migrate()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`نسق PoC v3 يعمل على http://localhost:${PORT}`);
      console.log(`جرّب: curl -H "Host: shorooq.${ROOT_DOMAIN}" http://localhost:${PORT}/`);
    });
  })
  .catch((err) => {
    console.error('فشل تجهيز قاعدة البيانات:', err);
    process.exit(1);
  });
