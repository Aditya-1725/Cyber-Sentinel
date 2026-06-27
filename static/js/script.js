/**
 * Cyber Sentinel — Client-side enhancements
 * - Loading indicator on form submit
 * - CSRF meta tag helpers
 * - Auto-dismiss flash messages
 */

document.addEventListener("DOMContentLoaded", function () {

    // ── Auto-dismiss flash messages after 6 s ──────────────────────────────
    const flashes = document.querySelectorAll(".flash");
    flashes.forEach(function (el) {
        setTimeout(function () {
            el.style.transition = "opacity .5s";
            el.style.opacity = "0";
            setTimeout(function () { el.remove(); }, 500);
        }, 6000);
    });

    // ── Loading state on primary-button forms ─────────────────────────────
    document.querySelectorAll("form").forEach(function (form) {
        form.addEventListener("submit", function () {
            const btn = form.querySelector(".primary-button[type='submit']");
            if (!btn) return;
            const original = btn.textContent;
            btn.disabled = true;
            btn.textContent = "Working…";
            // Re-enable after 60 s as a safety fallback
            setTimeout(function () {
                btn.disabled = false;
                btn.textContent = original;
            }, 60000);
        });
    });

    // ── Confirm resolve actions ────────────────────────────────────────────
    document.querySelectorAll(".btn-resolve").forEach(function (btn) {
        btn.addEventListener("click", function (e) {
            if (!confirm("Mark this alert as resolved?")) {
                e.preventDefault();
            }
        });
    });

});
