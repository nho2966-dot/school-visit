// إرسال آلي لاستمارة الزيارة PDF بالبريد للأخصائي بعد انتهاء فترة السماحية.
// الأسرار المطلوبة في Supabase ← Edge Functions ← Secrets (لا تُكتب هنا أبدًا):
//   RESEND_API_KEY        مفتاح Resend
//   REPORT_FROM_EMAIL     عنوان المرسل (اختياري؛ الافتراضي onboarding@resend.dev للتجربة)
//   CRON_SECRET           سر مشترك لاستدعاء الجدولة (نفسه في Vault باسم auto_email_cron_secret)
// SUPABASE_URL وSUPABASE_SERVICE_ROLE_KEY وSUPABASE_ANON_KEY تُحقن تلقائيًا.
import { createClient } from "jsr:@supabase/supabase-js@2";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY") || "";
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
  if (!r.ok) throw new Error(data?.message || data?.name || `Resend HTTP ${r.status}`);
  return data;
}
async function notify(v: Visit, ok: boolean, error = "") {
  try {
    const { data: admins } = await admin.from("profiles").select("id").eq("role", "admin").eq("is_active", true);
    const ids = [...new Set([v.supervisor_id, ...(admins || []).map((a: any) => a.id)].filter(Boolean))];
    await admin.from("notifications").insert(ids.map((id) => ({
      user_id: id,
      actor_name: "النظام",
      event_type: ok ? "report_email_sent" : "report_email_failed",
      visit_id: v.id,
      school_name: v.school_name || "",
      specialist_name: v.specialist_name || "",
      details: { to: specialistEmail(v), error },
    })));
    await admin.from("activity_log").insert({
      user_id: v.supervisor_id,
      action: ok ? "report_email_sent" : "report_email_failed",
      details: { visit_id: v.id, school: v.school_name || "", specialist: v.specialist_name || "", to: specialistEmail(v), error, actor_name: "النظام (إرسال آلي)" },
    });
  } catch (_) { /* الإشعار لا يعطّل الإرسال */ }
}
async function sendOne(v: Visit, settings: any): Promise<"sent" | "failed"> {
  const attempts = (v.report_email_attempts || 0) + 1;
  // مطالبة ذرية حتى لا يُرسل مرتين من تشغيلين متزامنين
  const { data: claimed } = await admin.from("visits")
    .update({ report_email_status: "sending", report_email_attempts: attempts })
    .eq("id", v.id).in("report_email_status", ["pending", "failed"]).select("id");
  if (!claimed?.length) return "failed";
  try {
    const { data: file, error: dlErr } = await admin.storage.from("visit-reports").download(v.report_pdf_path);
    if (dlErr || !file) throw new Error("تعذّر تنزيل PDF المحفوظ: " + (dlErr?.message || ""));
    const ae = settings.autoEmail || {};
    const subject = fill(ae.subject || "استمارة زيارة أخصائي الأنظمة المدرسية — {school}", v);
    const text = fill(ae.body || "مرفق تقرير الزيارة لمدرسة {school} بتاريخ {date}.", v);
    const sent = await resendSend({
      from: FROM,
      to: [specialistEmail(v)],
      subject,
      text,
      attachments: [{ filename: pdfName(v), content: await toBase64(file) }],
    });
    await admin.from("visits").update({
      report_email_status: "sent",
      report_email_sent_at: new Date().toISOString(),
      report_email_error: null,
      report_email_next_retry_at: null,
      report_email_resend_id: sent?.id || null,
    }).eq("id", v.id);
    await notify(v, true);
    return "sent";
  } catch (e) {
    const msg = String((e as Error)?.message || e);
    const backoffMin = Math.min(24 * 60, 15 * 2 ** (attempts - 1));
    await admin.from("visits").update({
      report_email_status: "failed",
      report_email_error: msg,
      report_email_next_retry_at: attempts >= MAX_ATTEMPTS
        ? null
        : new Date(Date.now() + backoffMin * 60000).toISOString(),
    }).eq("id", v.id);
    await notify(v, false, msg);
    return "failed";
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (!RESEND_KEY) return json({ ok: false, error: "RESEND_API_KEY غير مضبوط في أسرار Edge Functions" }, 500);
  const body = await req.json().catch(() => ({}));
  const auth = req.headers.get("authorization") || "";
  const isCron = (CRON_SECRET && req.headers.get("x-cron-secret") === CRON_SECRET) ||
    auth === `Bearer ${SERVICE_KEY}`;
  let isAdminCall = false;
  if (!isCron) {
    // استدعاء من الواجهة: أدمن فقط (اختبار / إرسال الآن)
    const userClient = createClient(SUPABASE_URL, ANON_KEY, { global: { headers: { Authorization: auth } } });
    const { data: { user } } = await userClient.auth.getUser();
    if (!user) return json({ ok: false, error: "غير مصرّح" }, 401);
    const { data: profile } = await admin.from("profiles").select("role,is_active").eq("id", user.id).maybeSingle();
    isAdminCall = profile?.role === "admin" && profile?.is_active;
    if (!isAdminCall) return json({ ok: false, error: "للأدمن فقط" }, 403);
  }

  if (body?.test) {
    const to = String(body.to || "").trim();
    if (!to.includes("@")) return json({ ok: false, error: "بريد اختبار غير صالح" }, 400);
    try {
      const r = await resendSend({
        from: FROM, to: [to],
        subject: "اختبار الإرسال الآلي — استمارة زيارة أخصائي الأنظمة المدرسية",
        text: "هذا بريد اختبار من نظام استمارة المشرفين. إن وصلك، فإعداد Resend يعمل، وسيُرسل تقرير الزيارة PDF للأخصائي آليًا بعد انتهاء فترة السماحية.",
      });
      return json({ ok: true, id: r?.id || null, from: FROM });
    } catch (e) {
      return json({ ok: false, error: String((e as Error)?.message || e) }, 502);
    }
  }

  const { data: cfg } = await admin.from("form_config").select("config").eq("id", 1).maybeSingle();
  const settings = cfg?.config?.settings || {};
  const graceDays = Number(settings.graceDays) || 5;
  if (settings.autoEmail?.enabled === false && !body?.force) {
    return json({ ok: true, sent: 0, failed: 0, skipped: 0, note: "الإرسال الآلي موقوف من إعدادات الأدمن" });
  }

  let q = admin.from("visits").select("*").is("deleted_at", null)
    .in("report_email_status", ["pending", "failed"])
    .not("report_pdf_path", "is", null).limit(50);
  if (body?.visit_id) q = q.eq("id", body.visit_id);
  const { data: visits, error } = await q;
  if (error) return json({ ok: false, error: error.message }, 500);

  let sent = 0, failed = 0, skipped = 0;
  for (const v of visits || []) {
    const due = body?.force && isAdminCall
      ? !!specialistEmail(v) && (v.report_email_status !== "sent")
      : isDue(v, graceDays);
    if (!due) { skipped++; continue; }
    (await sendOne(v, settings)) === "sent" ? sent++ : failed++;
  }
  return json({ ok: true, sent, failed, skipped });
});
