// إرسال آلي لاستمارة الزيارة PDF بالبريد للأخصائي بعد انتهاء فترة السماحية.
// الأسرار المطلوبة في Supabase ← Edge Functions ← Secrets (لا تُكتب هنا أبدًا):
//   RESEND_API_KEY        مفتاح Resend
//   REPORT_FROM_EMAIL     عنوان المرسل (اختياري؛ الافتراضي onboarding@resend.dev للتجربة)
//   CRON_SECRET           سر مشترك لاستدعاء الجدولة (نفسه في Vault باسم auto_email_cron_secret)
// SUPABASE_URL ومفاتيح Supabase تُحقن تلقائيًا: الجديدة SUPABASE_SECRET_KEYS/SUPABASE_PUBLISHABLE_KEYS
// (قاموس JSON) أو المفردة SUPABASE_SECRET_KEY/SUPABASE_PUBLISHABLE_KEY، والقديمة SERVICE_ROLE/ANON بديلًا.
import { createClient } from "jsr:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") || "";
// المشاريع الجديدة تحقن المفاتيح قاموس JSON (SUPABASE_SECRET_KEYS / SUPABASE_PUBLISHABLE_KEYS)
// أو مفردة (SUPABASE_SECRET_KEY / SUPABASE_PUBLISHABLE_KEY)، والقديمة SERVICE_ROLE/ANON.
// نوع المفتاح من بادئته الجديدة أو من حقل role داخل JWT القديم،
// حتى لا يُختار publishable مكان secret إن احتوى القاموس أكثر من قيمة.
function keyKind(k: string): string {
  if (k.startsWith("sb_secret_")) return "secret";
  if (k.startsWith("sb_publishable_")) return "publishable";
  try {
    const payload = JSON.parse(atob(k.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    if (payload?.role === "service_role") return "secret";
    if (payload?.role === "anon") return "publishable";
  } catch (_) { /* ليس JWT */ }
  return "";
}
function envKey(plural: string, singular: string, legacy: string, want: string): string {
  const candidates: string[] = [];
  const raw = Deno.env.get(plural) || "";
  if (raw) {
    try {
      const dict = JSON.parse(raw);
      if (typeof dict?.default === "string") candidates.push(dict.default);
      for (const v of Object.values(dict || {})) if (typeof v === "string") candidates.push(v);
    } catch (_) { if (!raw.trim().startsWith("{")) candidates.push(raw); }
  }
  for (const name of [singular, legacy]) {
    const v = Deno.env.get(name);
    if (v) candidates.push(v);
  }
  return candidates.find((k) => keyKind(k) === want) || candidates[0] || "";
}
const SERVICE_KEY = envKey("SUPABASE_SECRET_KEYS", "SUPABASE_SECRET_KEY", "SUPABASE_SERVICE_ROLE_KEY", "secret");
const ANON_KEY = envKey("SUPABASE_PUBLISHABLE_KEYS", "SUPABASE_PUBLISHABLE_KEY", "SUPABASE_ANON_KEY", "publishable");
const RESEND_KEY = Deno.env.get("RESEND_API_KEY") || "";
const FROM = Deno.env.get("REPORT_FROM_EMAIL") || "onboarding@resend.dev";
const CRON_SECRET = Deno.env.get("CRON_SECRET") || "";
const MAX_ATTEMPTS = 5;

const admin = createClient(SUPABASE_URL, SERVICE_KEY);
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-cron-secret",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

type Visit = Record<string, any>;

// لحظة استحقاق الإرسال: انتهاء السماحية، أو الاعتماد (قفل فوري)، وبعد أي فتح استثنائي لاحق.
export function dueAt(v: Visit, graceDays: number): number {
  const grace = new Date(v.created_at).getTime() + graceDays * 86400000;
  const unlock = v.unlock_until ? new Date(v.unlock_until).getTime() : 0;
  if (v.status === "approved" && unlock <= Date.now()) {
    return v.approved_at ? new Date(v.approved_at).getTime() : grace;
  }
  return Math.max(grace, unlock);
}
export function specialistEmail(v: Visit): string {
  return String(v.report_email_to || v.form_data?.specialist_email || v.form_data?.f_2_3 || "").trim();
}
export function isDue(v: Visit, graceDays: number, now = Date.now()): boolean {
  if (v.deleted_at) return false;
  if (!v.report_pdf_path || !specialistEmail(v)) return false;
  if ((v.report_email_status || "pending") === "sent") return false;
  if ((v.report_email_attempts || 0) >= MAX_ATTEMPTS) return false;
  if (v.report_email_next_retry_at && new Date(v.report_email_next_retry_at).getTime() > now) return false;
  return dueAt(v, graceDays) <= now;
}
function fill(tpl: string, v: Visit): string {
  const d = v.form_data || {};
  return tpl
    .replaceAll("{specialist}", v.specialist_name || "")
    .replaceAll("{school}", v.school_name || "")
    .replaceAll("{date}", v.visit_date || "")
    .replaceAll("{supervisor}", d.f_0_3 || "")
    .replaceAll("{rating}", v.rating || "")
    .replaceAll("{percentage}", v.percentage != null ? String(v.percentage) : "");
}
function pdfName(v: Visit): string {
  const priv = v.form_data?.visit_type === "school" ||
    String(v.form_data?.school_type || v.form_data?.f_1_4 || "").includes("خاص");
  return priv ? "تقرير زيارة مدرسية.pdf" : "تقرير زيارة أخصائي أنظمة مدرسية.pdf";
}
async function toBase64(blob: Blob): Promise<string> {
  const buf = new Uint8Array(await blob.arrayBuffer());
  let bin = "";
  for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(bin);
}
async function resendSend(payload: Record<string, unknown>) {
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: `Bearer ${RESEND_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const raw = String(data?.message || data?.name || "");
    if (/only send.*own email|verify a domain|domain is not verified/i.test(raw) || FROM === "onboarding@resend.dev") {
      throw new Error("خدمة البريد التجريبية لا ترسل إلا لبريد صاحب الحساب؛ إرسال التقرير لبريد الأخصائي يحتاج توثيق نطاق في Resend من الأدمن");
    }
    throw new Error(raw ? "تعذّر الإرسال عبر خدمة البريد: " + raw : "تعذّر الاتصال بخدمة البريد، حاول مرة أخرى بعد قليل");
  }
  return data;
}
async function notify(v: Visit, ok: boolean, error = "", db: any = admin, actorId: string | null = null) {
  try {
    const { data: admins } = await db.from("profiles").select("id").eq("role", "admin").eq("is_active", true);
    const ids = [...new Set([v.supervisor_id, actorId, ...(admins || []).map((a: any) => a.id)].filter(Boolean))];
    await db.from("notifications").insert(ids.map((id) => ({
      user_id: id,
      actor_id: actorId,
      actor_name: actorId ? "إرسال فوري من النظام" : "النظام",
      event_type: ok ? "report_email_sent" : "report_email_failed",
      visit_id: v.id,
      school_name: v.school_name || "",
      specialist_name: v.specialist_name || "",
      details: { to: specialistEmail(v), error },
    })));
    await db.from("activity_log").insert({
      user_id: actorId || v.supervisor_id,
      action: ok ? "report_email_sent" : "report_email_failed",
      details: { visit_id: v.id, school: v.school_name || "", specialist: v.specialist_name || "", to: specialistEmail(v), error, actor_name: actorId ? "إرسال فوري من النظام" : "النظام (إرسال آلي)" },
    });
  } catch (_) { /* الإشعار لا يعطّل الإرسال */ }
}
async function sendOne(v: Visit, settings: any, allowResend = false, db: any = admin, actorId: string | null = null): Promise<{ status: "sent" | "failed"; error?: string }> {
  const attempts = (v.report_email_attempts || 0) + 1;
  // مطالبة ذرية حتى لا يُرسل مرتين من تشغيلين متزامنين
  const { data: claimed, error: claimErr } = await db.from("visits")
    .update({ report_email_status: "sending", report_email_attempts: attempts })
    .eq("id", v.id)
    .in("report_email_status", allowResend ? ["pending", "failed", "sent"] : ["pending", "failed"])
    .select("id");
  if (claimErr) return { status: "failed", error: "تعذّر تحديث حالة إرسال الزيارة: " + claimErr.message };
  if (!claimed?.length) return { status: "failed", error: "الزيارة قيد الإرسال أو أُرسلت من تشغيل آخر، أو لا تملك صلاحية تحديثها" };
  try {
    const { data: file, error: dlErr } = await db.storage.from("visit-reports").download(v.report_pdf_path);
    if (dlErr || !file) throw new Error("تعذّر تنزيل PDF المحفوظ: " + (dlErr?.message || ""));
    const ae = settings.autoEmail || {};
    const subject = fill(ae.subject || "استمارة زيارة أخصائي الأنظمة المدرسية — {school}", v);
    const text = fill(ae.body || "مرفق تقرير الزيارة لمدرسة {school} بتاريخ {date}.", v);
    const sent = await resendSend({
      from: String(ae.fromEmail || "").trim() || FROM,
      to: [specialistEmail(v)],
      subject,
      text,
      attachments: [{ filename: pdfName(v), content: await toBase64(file) }],
    });
    const { error: sentErr } = await db.from("visits").update({
      report_email_status: "sent",
      report_email_sent_at: new Date().toISOString(),
      report_email_error: null,
      report_email_next_retry_at: null,
      report_email_resend_id: sent?.id || null,
    }).eq("id", v.id);
    if (sentErr) console.error("report_email sent update failed", sentErr.message);
    await notify(v, true, "", db, actorId);
    return { status: "sent" };
  } catch (e) {
    const msg = String((e as Error)?.message || e);
    const backoffMin = Math.min(24 * 60, 15 * 2 ** (attempts - 1));
    await db.from("visits").update({
      report_email_status: "failed",
      report_email_error: msg,
      report_email_next_retry_at: attempts >= MAX_ATTEMPTS
        ? null
        : new Date(Date.now() + backoffMin * 60000).toISOString(),
    }).eq("id", v.id);
    await notify(v, false, msg, db, actorId);
    return { status: "failed", error: msg };
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (!SUPABASE_URL || !ANON_KEY) {
    return json({ ok: false, error: "إعداد مفاتيح Supabase في الدالة ناقص (URL/publishable) — أعد نشر الدالة" }, 500);
  }
  if (!RESEND_KEY) return json({ ok: false, error: "RESEND_API_KEY غير مضبوط في أسرار Edge Functions" }, 500);
  const body = await req.json().catch(() => ({}));
  const auth = req.headers.get("authorization") || "";
  const isCron = (CRON_SECRET && req.headers.get("x-cron-secret") === CRON_SECRET) ||
    auth === `Bearer ${SERVICE_KEY}`;
  let isAdminCall = false;
  let callerId = "";
  let canManualSend = false;
  let userClient: any = null;
  if (!isCron) {
    // استدعاء من الواجهة: أدمن فقط (اختبار / إرسال الآن)
    const token = auth.replace(/^Bearer\s+/i, "").trim();
    if (!token) return json({ ok: false, error: "جلسة غير صالحة: لا يوجد رمز دخول — سجّل الدخول من جديد" }, 401);
    userClient = createClient(SUPABASE_URL, ANON_KEY, { global: { headers: { Authorization: auth } } });
    const { data: { user }, error: authErr } = await userClient.auth.getUser(token);
    if (authErr || !user) {
      return json({ ok: false, error: "جلسة غير صالحة أو منتهية — سجّل الخروج ثم الدخول من جديد" + (authErr?.message ? " (" + authErr.message + ")" : "") }, 401);
    }
    // ملف المستخدم الحالي بعميله نفسه: RLS يسمح بقراءة ملفه، فلا يعتمد التحقق
    // على مفتاح خدمة قد يكون publishable في المشاريع الجديدة (permission denied).
    callerId = user.id;
    const { data: profile, error: profileErr } = await userClient.from("profiles")
      .select("role,is_active,permissions").eq("id", user.id).maybeSingle();
    if (profileErr) return json({ ok: false, error: "تعذّر التحقق من صلاحية الأدمن: " + profileErr.message }, 500);
    isAdminCall = profile?.role === "admin" && !!profile?.is_active;
    const emailPerm = (profile?.permissions || {}).specialistEmail;
    canManualSend = !!profile?.is_active && (isAdminCall || emailPerm === true ||
      (emailPerm === undefined && ["supervisor", "senior"].includes(profile?.role || "")));
    const manualVisit = !!(body?.visit_id && body?.force);
    const planPerm = (profile?.permissions || {}).manage_visit_plan;
    const canPlanPdf = !!profile?.is_active && (isAdminCall || planPerm === true);
    if (!isAdminCall && !(manualVisit && canManualSend) && !(body?.plan_pdf && canPlanPdf)) {
      return json({ ok: false, error: profile && !profile.is_active
        ? "حسابك موقوف — لا يمكنك الإرسال الآلي"
        : manualVisit
        ? "ليست لديك صلاحية إرسال إيميل للأخصائي"
        : "ليست لديك صلاحية أدمن — الاختبار والإرسال الجماعي للأدمن فقط" }, 403);
    }
  }

  const settingsDb = isCron ? admin : userClient;
  const { data: cfgEarly } = await settingsDb.from("form_config").select("config").eq("id", 1).maybeSingle();
  const settings = cfgEarly?.config?.settings || {};
  if (body?.test) {
    const to = String(body.to || "").trim();
    if (!to.includes("@")) return json({ ok: false, error: "بريد اختبار غير صالح" }, 400);
    try {
      const r = await resendSend({
        from: String(settings?.autoEmail?.fromEmail || "").trim() || FROM, to: [to],
        subject: "اختبار الإرسال الآلي — استمارة زيارة أخصائي الأنظمة المدرسية",
        text: "هذا بريد اختبار من نظام استمارة المشرفين. إن وصلك، فإعداد Resend يعمل، وسيُرسل تقرير الزيارة PDF للأخصائي آليًا بعد انتهاء فترة السماحية.",
      });
      return json({ ok: true, id: r?.id || null, from: String(settings?.autoEmail?.fromEmail || "").trim() || FROM });
    } catch (e) {
      return json({ ok: false, error: String((e as Error)?.message || e) }, 502);
    }
  }

  // إرسال PDF خطة مشرف قبل الاعتماد (أدمن أو صاحب صلاحية إدارة خطط الزيارات) — لا يعتمد الخطة
  if (body?.plan_pdf) {
    const pp = body.plan_pdf;
    const to = String(pp.to || "").trim();
    if (!to.includes("@")) return json({ ok: false, error: "بريد المشرف غير صالح" }, 400);
    const b64 = String(pp.pdf_base64 || "");
    if (!b64 || b64.length > 14_000_000) return json({ ok: false, error: "ملف PDF الخطة مفقود أو كبير جدًا" }, 400);
    try {
      const r = await resendSend({
        from: String(settings?.autoEmail?.fromEmail || "").trim() || FROM,
        to: [to],
        subject: String(pp.subject || "خطة زياراتك قبل الاعتماد").slice(0, 200),
        text: String(pp.text || "مرفق PDF خطة زياراتك قبل الاعتماد للاطلاع.").slice(0, 2000),
        attachments: [{ filename: String(pp.filename || "خطة الزيارات.pdf").slice(0, 160), content: b64 }],
      });
      return json({ ok: true, id: r?.id || null });
    } catch (e) {
      return json({ ok: false, error: String((e as Error)?.message || e) }, 502);
    }
  }

  // الإرسال الفوري من الواجهة يعمل بعميل المستخدم الحالي نفسه (أدمن/صاحب الزيارة)
  // فتطبق RLS ولا يعتمد على منح service_role. الجدولة وحدها بمفتاح الخدمة.
  const db = isCron ? admin : userClient;
  if (isCron && keyKind(SERVICE_KEY) !== "secret") {
    return json({ ok: false, error: "مفتاح خدمة Supabase في الدالة ليس secret — تحقق من أسرار Edge Functions وأعد نشر الدالة" }, 500);
  }
  // الإعدادات قُرئت أعلاه قبل بريد الاختبار
  const graceDays = Number(settings.graceDays) || 5;
  if (settings.autoEmail?.enabled === false && !body?.force) {
    return json({ ok: true, sent: 0, failed: 0, skipped: 0, note: "الإرسال الآلي موقوف من إعدادات الأدمن" });
  }

  const manualVisit = !!(body?.visit_id && body?.force && !isCron);
  let q = db.from("visits").select("*").is("deleted_at", null).limit(50);
  if (body?.visit_id) q = q.eq("id", body.visit_id);
  else q = q.in("report_email_status", ["pending", "failed"]).not("report_pdf_path", "is", null);
  const { data: visits, error } = await q;
  if (error) return json({ ok: false, error: error.message }, 500);
  if (body?.visit_id && !(visits || []).length) {
    return json({ ok: false, error: "الزيارة غير موجودة أو محذوفة" }, 404);
  }

  let sent = 0, failed = 0, skipped = 0;
  let lastError = "";
  for (const v of visits || []) {
    if (manualVisit) {
      if (!isAdminCall && v.supervisor_id !== callerId) {
        return json({ ok: false, error: "يمكنك إرسال زياراتك فقط؛ إرسال زيارة مشرف آخر للأدمن" }, 403);
      }
      if (!specialistEmail(v)) return json({ ok: false, error: "لا يوجد بريد للأخصائي في هذه الزيارة" }, 400);
      if (!v.report_pdf_path) return json({ ok: false, error: "لا يوجد PDF محفوظ لهذه الزيارة — احفظها من جديد ثم أعد الإرسال" }, 400);
      const r = await sendOne(v, settings, true, db, callerId);
      if (r.status === "sent") sent++; else { failed++; lastError = r.error || ""; }
      continue;
    }
    const due = body?.force && isAdminCall
      ? !!specialistEmail(v) && !!v.report_pdf_path && (v.report_email_status !== "sent")
      : isDue(v, graceDays);
    if (!due) { skipped++; continue; }
    const r = await sendOne(v, settings, false, db, isCron ? null : callerId);
    if (r.status === "sent") sent++; else { failed++; lastError = r.error || ""; }
  }
  return json({ ok: failed === 0, sent, failed, skipped, ...(lastError ? { error: lastError } : {}) });
});
