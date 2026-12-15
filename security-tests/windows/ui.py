"""DOM helpers for answering the scratch app's own prompts over CDP (types like a user would)."""
import json

from cdp import Page

JS_CLICK = """(label => { const b=[...document.querySelectorAll('button')].filter(b=>b.getClientRects().length>0 &&
  b.innerText.trim()===label); if(!b.length) return false; b[b.length-1].click(); return true; })(%s)"""


def click(p: Page, label: str) -> bool:
    return bool(p.eval(JS_CLICK % json.dumps(label)))


def answer_password(p: Page, password: str) -> bool:
    """Fill the visible password field of the top dialog through a real key-event insert, then Confirm."""
    focused = p.eval("""(() => { const d=[...document.querySelectorAll('[role=dialog]')].filter(e=>e.getClientRects().length>0);
      const box=(d[d.length-1]||document).querySelector('input[type=password]'); if(!box) return false;
      box.focus(); return true; })()""")
    if not focused:
        return False
    p.send("Input.insertText", {"text": password})
    return click(p, "Confirm")


def dialogs(p: Page) -> list:
    return p.eval("[...document.querySelectorAll('[role=dialog]')].filter(e=>e.getClientRects().length>0)"
                  ".map(e=>e.innerText.slice(0,160))")
