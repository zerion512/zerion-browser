import { el } from "../core/format.js";
import { t } from "../core/i18n.js";
import { formatError, invoke } from "../ipc.js";
import { toast } from "./toast.js";

export async function renderDnsPanel(container, setSubtitle) {
  container.innerHTML = "";
  setSubtitle("DoH");

  const domIn = el("input", { type: "text", placeholder: "example.com" });
  const typeSel = el("select", {}, [
    el("option", { value: "A", text: "A" }),
    el("option", { value: "AAAA", text: "AAAA" }),
    el("option", { value: "TXT", text: "TXT" }),
    el("option", { value: "MX", text: "MX" }),
    el("option", { value: "CNAME", text: "CNAME" })
  ]);

  const resultWrap = el("div", { class: "list-table" });

  const form = el(
    "form",
    {
      class: "card",
      onSubmit: async (e) => {
        e.preventDefault();
        const domain = domIn.value.trim();
        if (!domain) return;
        resultWrap.innerHTML = "";
        resultWrap.appendChild(el("div", { class: "dim", text: "..." }));
        try {
          const res = await invoke("dns_lookup", { domain, recordType: typeSel.value });
          resultWrap.innerHTML = "";
          if (res.records.length === 0) {
            resultWrap.appendChild(el("div", { class: "dim", text: t("sec_no_entries") }));
          } else {
            for (const rec of res.records) {
              resultWrap.appendChild(
                el("div", { class: "list-row" }, [
                  el("div", { class: "list-row-main" }, [
                    el("span", { class: "list-row-title mono", text: `${rec.record_type} ${rec.data}` }),
                    el("span", { class: "list-row-meta", text: `${rec.name} · TTL ${rec.ttl}s` })
                  ])
                ])
              );
            }
          }
        } catch (err) {
          resultWrap.innerHTML = "";
          toast(formatError(err));
        }
      }
    },
    [
      el("h3", { class: "card-title", text: t("dns_title") }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field" }, [el("label", { text: t("lbl_domain") }), domIn]),
        el("div", { class: "field" }, [el("label", { text: t("dns_lbl_type") }), typeSel])
      ]),
      el("div", { class: "btn-row" }, [
        el("button", { class: "btn-primary", type: "submit", text: t("dns_btn_query") })
      ])
    ]
  );

  const outCard = el("div", { class: "card" }, [
    el("h3", { class: "card-title", text: t("dns_result_title") }),
    resultWrap
  ]);

  container.appendChild(form);
  container.appendChild(outCard);
}
