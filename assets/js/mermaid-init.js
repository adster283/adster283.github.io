import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";

const blocks = Array.from(document.querySelectorAll(".mermaid"));
blocks.forEach((el) => el.setAttribute("data-source", el.textContent));

const renderDiagrams = async (theme) => {
  try {
    mermaid.initialize({
      startOnLoad: false,
      theme: theme === "light" ? "default" : "dark",
      securityLevel: "strict"
    });
    for (const el of blocks) {
      el.removeAttribute("data-processed");
      el.textContent = el.getAttribute("data-source");
    }
    await mermaid.run({ nodes: blocks });
  } catch (_) {}
};

renderDiagrams(document.documentElement.getAttribute("data-theme") || "dark");
window.addEventListener("secnotes:themechange", (e) => renderDiagrams(e.detail.theme));
