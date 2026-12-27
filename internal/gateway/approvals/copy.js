// SPDX-License-Identifier: AGPL-3.0-only
// The only script on our pages. It copies the text beside a button, and nothing
// else. The page policy names it by its hash, so no other script can run. The
// buttons stay hidden when it can't run.
"use strict";
for (const box of document.querySelectorAll(".copy")) {
  const text = box.querySelector("pre"), button = box.querySelector("button"), said = box.querySelector("[role=status]");
  let timer;
  button.hidden = false;
  button.addEventListener("click", async () => {
    let done = true;
    try {
      // Without the last line break, or a terminal would run it on paste.
      await navigator.clipboard.writeText(text.textContent.trim());
    } catch {
      done = false;
      getSelection().selectAllChildren(text);
    }
    clearTimeout(timer);
    box.classList.toggle("copied", done);
    said.textContent = done ? "Copied" : "Selected. Copy it with your keyboard or the menu.";
    timer = setTimeout(() => {
      box.classList.remove("copied");
      said.textContent = "";
    }, 4000);
  });
}
