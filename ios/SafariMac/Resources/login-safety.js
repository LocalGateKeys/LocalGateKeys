"use strict";
// Testable, conservative DOM policy. No network or vault access in this module.
(() => {
 // Strict shape check: a page element with id="LGKHeuristics" is reachable
 // through named property access and must never stand in for the module.
 const H=typeof globalThis.LGKHeuristics?.isSignInLabel==="function"?globalThis.LGKHeuristics:null;
 const fallbackSignIn=new Set(["sign in","signin","log in","login","log on","zaloguj","zaloguj się"]);
 const isSignInLabel=label=>H?H.isSignInLabel(label):fallbackSignIn.has(clean(label));
 const clean = s => String(s || "").replace(/\s+/g," ").trim().toLowerCase();
 // Page-controlled attribute and label text is cut to this length before any
 // field-hint regex runs: a 60 kB attribute must not stall the content script
 // (some hint patterns backtrack). Real names, ids and labels are far shorter.
 const HINT_TEXT_MAX=256;
 const hintText = parts => parts.map(v=>String(v ?? "").slice(0,HINT_TEXT_MAX)).join(" ");
 // ---- Open shadow DOM traversal. Closed roots (including our own UI) are
 // invisible to this walk by construction. Depth is bounded.
 const MAX_SHADOW_DEPTH=6;
 function shadowRoots(root=document, depth=0, out=[]) {
   if (depth>MAX_SHADOW_DEPTH || !root || typeof root.querySelectorAll!=="function") return out;
   for (const el of root.querySelectorAll("*")) {
     if (el.shadowRoot) { out.push(el.shadowRoot); shadowRoots(el.shadowRoot, depth+1, out); }
   }
   return out;
 }
 function queryAll(selector, root=document) {
   const out=Array.from(root.querySelectorAll(selector));
   for (const sr of shadowRoots(root)) out.push(...sr.querySelectorAll(selector));
   return out;
 }
 // ---- Top-layer covers (design decision 2026-11-12). The panel and icon
 // hosts sit in the top layer (popover="manual"), so only another top-layer
 // element, its ::backdrop, or a view transition can paint above them, and
 // with pointer-events:none elementFromPoint does not see it. Firefox and
 // Safari have no IntersectionObserver v2 to report that, so the click-time
 // check looks for them itself: in the document, open shadow roots and closed
 // ones where the browser lets an extension open them (Firefox content
 // scripts: el.openOrClosedShadowRoot; Chromium: chrome.dom).
 const TOP_LAYER=[":popover-open","dialog:modal",":fullscreen"];
 function anyShadowRoot(el) {
   try { const r=el.openOrClosedShadowRoot; if (r) return r; } catch {}
   try {
     const dom=globalThis.chrome?.dom;
     if (dom && typeof dom.openOrClosedShadowRoot==="function") { const r=dom.openOrClosedShadowRoot(el); if (r) return r; }
   } catch {}
   return el.shadowRoot || null;
 }
 function everyElement(root=document, depth=0, out=[]) {
   if (depth>MAX_SHADOW_DEPTH || !root || typeof root.querySelectorAll!=="function") return out;
   for (const el of root.querySelectorAll("*")) {
     out.push(el);
     const sr=anyShadowRoot(el);
     if (sr) everyElement(sr, depth+1, out);
   }
   return out;
 }
 function inTopLayer(el) {
   for (const selector of TOP_LAYER) { try { if (el.matches(selector)) return true; } catch {} }
   return false;
 }
 const noPaint = v => { const s=clean(v); return !s || s==="none"; };
 function transparentColor(v) {
   const s=clean(v);
   return s==="transparent" || /^rgba\(.*,\s*0(\.0+)?\)$/.test(s) || /\/\s*0(\.0+)?%?\)$/.test(s);
 }
 // Whether an element's ::backdrop paints anything. A style the browser
 // cannot give (no properties) counts as painting: fail closed.
 function backdropPaints(el) {
   let s;
   try { s=getComputedStyle(el,"::backdrop"); } catch { return true; }
   if (!s || !s.length) return true;
   if (clean(s.display)==="none") return false;
   if (!transparentColor(s.backgroundColor) || !noPaint(s.backgroundImage)) return true;
   if (!noPaint(s.backdropFilter) || !noPaint(s.filter) || !noPaint(s.boxShadow)) return true;
   return ["borderTopStyle","borderRightStyle","borderBottomStyle","borderLeftStyle","outlineStyle"].some(k=>!noPaint(s[k]) && clean(s[k])!=="hidden");
 }
 function viewTransitionActive() {
   try { if (document.activeViewTransition) return true; } catch {}
   try { return document.documentElement.matches(":active-view-transition"); } catch { return false; }
 }
 // rect: the host's box; ours: our own hosts. True when something in the top
 // layer may paint over rect.
 function topLayerCover(rect, ours=new Set()) {
   if (viewTransitionActive()) return true;
   for (const el of everyElement()) {
     if (ours.has(el) || !inTopLayer(el)) continue;
     const r=el.getBoundingClientRect();
     if (r.right>rect.left && r.left<rect.right && r.bottom>rect.top && r.top<rect.bottom) return true;
     if (backdropPaints(el)) return true;
   }
   return false;
 }
 // Composed-tree parent: crosses from a shadow root up to its host.
 function composedParent(el) {
   if (el.parentElement) return el.parentElement;
   const root=el.getRootNode?.();
   return root && root.host instanceof Element ? root.host : null;
 }
 // Opacity below this is treated as invisible: a near-transparent field is a
 // harvesting trick, not a design choice.
 const MIN_OPACITY=0.1;
 // clip-path shapes that leave nothing (or next to nothing) of the box.
 function clipPathHides(value) {
   const v=clean(value);
   if (!v || v==="none") return false;
   const inset=/^inset\(([^)]*)\)/.exec(v);
   if (inset) return inset[1].split(/\s+round\s+/)[0].trim().split(/\s+/).some(part=>/%$/.test(part) && parseFloat(part)>=50);
   return /^(circle|ellipse)\(\s*0(px|%)?(\s|\)|$)/.test(v);
 }
 // Legacy `clip: rect(...)` (the "screen-reader only" pattern) with no area.
 function clipHides(value) {
   const m=/^rect\(([^)]*)\)$/.exec(clean(value));
   if (!m) return false;
   const n=m[1].split(/[\s,]+/).filter(Boolean).map(x=>x==="auto"?null:parseFloat(x));
   if (n.length!==4 || n.some(x=>x!==null && !Number.isFinite(x))) return false;
   const [top,right,bottom,left]=n;
   return (right!==null && left!==null && right-left<1) || (bottom!==null && top!==null && bottom-top<1);
 }
 const clipsOverflow=s=>[s.overflow,s.overflowX,s.overflowY].some(v=>v==="hidden" || v==="clip");
 // Alpha of a computed colour (rgb/rgba, or the "/ a" form of newer colour
 // functions); 1 when it states none.
 function colorAlpha(v) {
   const s=clean(v);
   if (!s || s==="transparent") return 0;
   const m=/^rgba\([^)]*,\s*([\d.]+)(%?)\s*\)$/.exec(s) || /\/\s*([\d.]+)(%?)\s*\)$/.exec(s);
   if (!m) return 1;
   const a=parseFloat(m[1])/(m[2]?100:1);
   return Number.isFinite(a) ? Math.max(0,Math.min(1,a)) : 1;
 }
 // Product of every opacity() in a `filter` (EXT-3: filter:opacity(0)).
 function filterOpacity(value) {
   const v=clean(value);
   if (!v || v==="none") return 1;
   let product=1;
   for (const m of v.matchAll(/opacity\(\s*([\d.]+)(%?)\s*\)/g)) {
     const a=parseFloat(m[1])/(m[2]?100:1);
     product*=Number.isFinite(a) ? Math.max(0,Math.min(1,a)) : 0;
   }
   return product;
 }
 // A mask that may leave nothing of the box (EXT-3). A gradient mask hides
 // when no colour stop is at least MIN_OPACITY opaque; an image mask (url(),
 // image-set(), element()) cannot be read here and counts as hiding, as does
 // luminance mode (a black mask hides everything).
 const GRADIENT_MASK=/^((repeating-)?(linear|radial|conic)-gradient\(.*\)\s*,?\s*)+$/;
 const MASK_COLOR=/(rgba?|hsla?|color|oklch|oklab|lab|lch|hwb)\([^()]*\)|transparent/g;
 function maskHides(s) {
   const modes=clean(s.maskMode || s.webkitMaskMode || "");
   for (const value of [s.maskImage, s.webkitMaskImage]) {
     const v=clean(value);
     if (!v || v==="none") continue;
     if (/luminance/.test(modes) || !GRADIENT_MASK.test(v)) return true;
     if (!(v.match(MASK_COLOR) || []).some(c=>colorAlpha(c)>=MIN_OPACITY)) return true;
   }
   return false;
 }
 const BORDER_SIDES=["Top","Right","Bottom","Left"];
 function borderPaints(s) {
   return BORDER_SIDES.some(side=>!noPaint(s[`border${side}Style`]) && clean(s[`border${side}Style`])!=="hidden" &&
     parseFloat(s[`border${side}Width`])>0 && colorAlpha(s[`border${side}Color`])>=MIN_OPACITY);
 }
 // A password field whose text, background and border are all transparent
 // shows nothing at all (EXT-3). Other fields are left alone: one-time-code
 // widgets commonly draw their digits outside a transparent input.
 function transparentPasswordField(el,s) {
   if (!(el instanceof HTMLInputElement) || el.type!=="password") return false;
   const fill=s.webkitTextFillColor;
   const textAlpha=Math.min(colorAlpha(s.color), fill ? colorAlpha(fill) : 1);
   if (textAlpha>=MIN_OPACITY) return false;
   if (colorAlpha(s.backgroundColor)>=MIN_OPACITY || !noPaint(s.backgroundImage)) return false;
   return !borderPaints(s);
 }
 function visible(el) {
   if (!(el instanceof HTMLElement) || !el.isConnected || el.hidden || el.closest('[inert],[aria-hidden="true"]')) return false;
   if (el instanceof HTMLInputElement && (el.disabled || el.readOnly)) return false;
   // Opacity multiplies down the tree: three .3 ancestors leave .027.
   let opacity=1;
   for (let p=el;p instanceof HTMLElement;p=composedParent(p)) {
     const s=getComputedStyle(p);
     if (s.display === "none" || s.visibility !== "visible" || !(Number(s.opacity) >= MIN_OPACITY)) return false;
     opacity*=Number(s.opacity)*filterOpacity(s.filter);
     if (!(opacity >= MIN_OPACITY)) return false;
     if (clipPathHides(s.clipPath) || clipHides(s.clip) || maskHides(s)) return false;
     // Blending can make the field match whatever is behind it (white "screen" on white).
     const blend=clean(s.mixBlendMode);
     if (blend && blend!=="normal") return false;
     if (p===el && transparentPasswordField(el,s)) return false;
     // A zero-size ancestor that clips its overflow hides everything inside it.
     if (p!==el && clipsOverflow(s)) { const pr=p.getBoundingClientRect(); if (pr.width<1 || pr.height<1) return false; }
   }
   const r=el.getBoundingClientRect();
   return r.width>=4 && r.height>=4 && r.bottom>0 && r.right>0 && r.top<innerHeight && r.left<innerWidth;
 }
 // Topmost element at a point, descending through open shadow hosts so that a
 // field inside a shadow tree is recognised while an overlay still rejects it.
 function deepElementFromPoint(x,y) {
   let hit=document.elementFromPoint(x,y);
   for (let i=0;i<MAX_SHADOW_DEPTH && hit && hit.shadowRoot && typeof hit.shadowRoot.elementFromPoint==="function";i++) {
     const inner=hit.shadowRoot.elementFromPoint(x,y);
     if (!inner || inner===hit) break;
     hit=inner;
   }
   return hit;
 }
 // Whether `other` contains `el` in the composed tree (crossing shadow roots).
 function composedContains(other,el) {
   for (let p=el;p;p=composedParent(p)) if (p===other) return true;
   return false;
 }
 // An element that paints an opaque box: a background colour, a background
 // image, or replaced content.
 const REPLACED=new Set(["IMG","VIDEO","CANVAS","IFRAME","OBJECT","EMBED","svg"]);
 function paintsOpaque(node,s) {
   if (s.visibility!=="visible" || !(Number(s.opacity)*filterOpacity(s.filter) >= 0.5)) return false;
   return colorAlpha(s.backgroundColor)>=0.5 || !noPaint(s.backgroundImage) || REPLACED.has(node.tagName);
 }
 // EXT-3: elementFromPoint (and elementsFromPoint) skip an element with
 // pointer-events:none, so a page can lay an opaque cover over a field and the
 // hit test still finds the field. Look for such a cover directly: an opaque
 // pointer-events:none element (not an ancestor or descendant of the field)
 // whose box holds every sample point and that paints above the field (later
 // in tree order, or positioned). The scan is bounded; past the bound it
 // gives up (the other checks still apply).
 const MAX_COVER_SCAN=6000;
 function pointerlessCover(el,points) {
   const all=everyElement();
   const following=typeof Node!=="undefined" ? Node.DOCUMENT_POSITION_FOLLOWING : 4;
   for (let i=0;i<all.length && i<MAX_COVER_SCAN;i++) {
     const node=all[i];
     if (node===el || el.contains(node) || composedContains(node,el)) continue;
     const b=node.getBoundingClientRect();
     if (!points.every(([x,y])=>x>=b.left && x<b.right && y>=b.top && y<b.bottom)) continue;
     let s;
     try { s=getComputedStyle(node); } catch { continue; }
     if (clean(s.pointerEvents)!=="none" || !paintsOpaque(node,s)) continue;
     if ((el.compareDocumentPosition(node) & following) || (clean(s.position) && clean(s.position)!=="static")) return true;
   }
   return false;
 }
 function onTop(el) {
   if (!visible(el)) return false;
   const r=el.getBoundingClientRect();
   // Left inner point avoids our small icon on the right edge of the field.
   const x=Math.max(1,Math.min(innerWidth-1,r.left+Math.min(10,r.width/2)));
   const y=Math.max(1,Math.min(innerHeight-1,r.top+r.height/2));
   const hit=deepElementFromPoint(x,y);
   if (!(hit===el || el.contains(hit))) return false;
   // Covered only when the left, middle and right of the field are all under
   // an opaque element: a floating label over part of the field is fine.
   const xs=[x, r.left+r.width/2, r.right-Math.min(30,r.width/4)].map(v=>Math.max(1,Math.min(innerWidth-1,v)));
   return !pointerlessCover(el,xs.map(px=>[px,y]));
 }
 // ---- New-password fields (sign-up, change-password). autocomplete wins;
 // without it, a name/label hint, a password + confirm pair, or a sign-up URL.
 const newPwHint=/(^|[^a-z])(new|create|choose|confirm|repeat|retype|re-?enter|verify|sign[\s_-]?up|register|neu|bestätig|wiederhol|nuev|crear|confirmar|repetir|nouve|créer|confirmer|répét|nuov|crea|conferma|ripet|nieuw|bevestig|herhaal|now[eay]|potwierd|powtórz|utwórz|criar)|新しい|確認|再入力|作成|새|확인|재입력|만들|新|确认|再次|创建/i;
 const curPwHint=/(^|[^a-z])(current|old|existing|aktuell|bisherig|actual|anterior|actuel|ancien|attual|vecchi|huidig|oud|obecn|star[eay]|atual)|現在|기존|현재|当前|旧/i;
 const signUpPath=/(^|[/_-])(sign[-_]?up|register|registration|join|create[-_]?account|new[-_]?account)([/_.-]|$)/i;
 function newPassword(el) {
   if (!(el instanceof HTMLInputElement) || el.type!=="password") return false;
   const ac=clean(el.autocomplete);
   if (ac==="new-password") return true;
   if (ac==="current-password") return false;
   const hint=otpText(el);
   if (curPwHint.test(hint)) return false;
   if (newPwHint.test(hint)) return true;
   const scope=el.form || el.getRootNode();
   const pw=typeof scope.querySelectorAll==="function" ? Array.from(scope.querySelectorAll('input[type="password"]')).filter(f=>(f.form||f.getRootNode())===scope && visible(f)) : [];
   if (pw.some(f=>clean(f.autocomplete)==="current-password" || curPwHint.test(otpText(f)))) return false;
   if (pw.length===2 && pw.includes(el)) return true;
   return pw.length===1 && signUpPath.test(location.pathname);
 }
 function currentPassword(el) { return el instanceof HTMLInputElement && el.type==="password" && clean(el.autocomplete)!=="new-password" && onTop(el); }
 // ---- Form destination. A form is safe only when every way it can be
 // submitted stays on this origin in this browsing context: its own action and
 // target, every submit button's formaction / formtarget (including buttons
 // associated through form="id"), the document base URL and base target.
 // HTMLFormElement is [LegacyOverrideBuiltIns] (a control named "action",
 // "elements" or "getAttribute" shadows the property), so the prototype
 // accessors are called instead of the page-shadowable instance properties.
 const getter=(proto,name)=>Object.getOwnPropertyDescriptor(proto,name)?.get;
 const elementGetAttribute=Element.prototype.getAttribute, elementHasAttribute=Element.prototype.hasAttribute;
 const attr=(el,name)=>elementGetAttribute.call(el,name);
 const hasAttr=(el,name)=>elementHasAttribute.call(el,name);
 const formElements=getter(HTMLFormElement.prototype,"elements");
 const formActionIdl=getter(HTMLFormElement.prototype,"action");
 const submitterActionIdl=el=>getter(el instanceof HTMLButtonElement?HTMLButtonElement.prototype:HTMLInputElement.prototype,"formAction");
 function sameOrigin(url) { try { return new URL(url).origin===location.origin; } catch { return false; } }
 // A javascript: action never sends the form anywhere: the browser runs the
 // script in this page instead of navigating. Only bodies that provably do
 // nothing are accepted (React's form-action placeholder, which throws a fixed
 // string, and the classic void(0) / empty forms), so injected markup cannot
 // use the action to read the filled fields.
 const inertScript=/^javascript:\s*(?:;?|void\s*\(?\s*0\s*\)?\s*;?|(?:return\s+)?false\s*;?|undefined\s*;?|\/\/.*|throw new Error\((?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")\)\s*;?)\s*$/i;
 function staysHere(url, strict=false) {
   const text=String(url ?? "").trim();
   if (/^javascript:/i.test(text)) { try { return inertScript.test(decodeURIComponent(text)) && inertScript.test(text); } catch { return false; } }
   return sameOrigin(text) || (!strict && sameSite(text));
 }
 // ---- Same site. A sign-in form often posts to another host of the same
 // site (www.example.com to auth.example.com). That is allowed over https
 // only, on the default port, and only inside this page's registrable domain,
 // which the background works out from the packaged public suffix list and
 // hands over with setSite. Until it does, and on http pages, IP addresses
 // and hosts without a registrable domain, only this origin is accepted.
 let site=null;
 function setSite(value) {
   site=null;
   if (typeof value!=="string" || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(value) || value.length>253) return false;
   const host=location.hostname;
   if (location.protocol!=="https:" || !(host===value || host.endsWith("."+value))) return false;
   site=value;
   return true;
 }
 function sameSite(url) {
   if (!site || location.protocol!=="https:") return false;
   try {
     const u=new URL(url);
     return u.protocol==="https:" && !u.port && !u.username && !u.password && (u.hostname===site || u.hostname.endsWith("."+site));
   } catch { return false; }
 }
 function selfTarget(value) { const t=clean(value); return !t || t==="_self"; }
 // An injected <base href> re-targets every relative URL on the page and a
 // <base target> every form without its own target.
 function baseSafe() {
   if (!sameOrigin(document.baseURI)) return false;
   const base=document.querySelector("base[target]");
   return !base || selfTarget(attr(base,"target"));
 }
 // The URL the browser submits to, resolved against the document base URL by
 // the IDL attributes (form.action / submitter.formAction). An empty
 // formaction / action means the document URL.
 function resolvedAction(form, submitter) {
   if (submitter && hasAttr(submitter,"formaction")) {
     const raw=attr(submitter,"formaction");
     if (!raw.trim()) return location.href;
     const idl=submitterActionIdl(submitter);
     return idl ? idl.call(submitter) : new URL(raw,document.baseURI).href;
   }
   const raw=attr(form,"action");
   if (raw===null || !raw.trim()) return location.href;
   return formActionIdl ? formActionIdl.call(form) : new URL(raw,document.baseURI).href;
 }
 function resolvedTarget(form, submitter) {
   if (submitter && hasAttr(submitter,"formtarget")) return attr(submitter,"formtarget");
   return attr(form,"target") ?? "";
 }
 // Every control that can submit this form: <button type=submit>, input
 // type=submit, and input type=image (left out of form.elements by spec).
 function formSubmitters(form) {
   const listed=Array.from(formElements.call(form)).filter(el=>(el instanceof HTMLButtonElement && el.type==="submit") || (el instanceof HTMLInputElement && el.type==="submit"));
   const root=form.getRootNode();
   const images=typeof root.querySelectorAll==="function" ? Array.from(root.querySelectorAll('input[type="image" i]')).filter(el=>el.form===form) : [];
   return [...listed, ...images];
 }
 // strict: this origin only (automatic sign-in never posts to another host).
 function safeForm(form, submitter=null, strict=false) {
   if (!(form instanceof HTMLFormElement) || !form.isConnected) return false;
   try {
     if (!baseSafe()) return false;
     const ways=[null, ...formSubmitters(form)];
     if (submitter && !ways.includes(submitter)) ways.push(submitter);
     return ways.every(b=>staysHere(resolvedAction(form,b),strict) && selfTarget(resolvedTarget(form,b)));
   } catch { return false; }
 }
 // Attribute fingerprint of the form, compared by unchanged()/cardUnchanged().
 function formState(form) {
   return form ? {action:attr(form,"action"),method:attr(form,"method"),target:attr(form,"target")} : {action:undefined,method:undefined,target:undefined};
 }
 function sameFormState(ctx) {
   const now=formState(ctx.form);
   return now.action===ctx.action && now.method===ctx.method && now.target===ctx.target;
 }
 function snapshot(field, usernameOnly=false) {
   if (!onTop(field) || (!usernameOnly && !currentPassword(field))) throw new Error(tr("err_target_field_hidden"));
   const form=field.form;
   if (form && !safeForm(form)) throw new Error(tr("err_form_other_origin"));
   return {field,form,origin:location.origin,type:field.type,autocomplete:field.autocomplete,usernameOnly,...formState(form)};
 }
 function unchanged(ctx) {
   return ctx.origin===location.origin && document.visibilityState==="visible" && ctx.field.form===ctx.form &&
     ctx.field.type===ctx.type && ctx.field.autocomplete===ctx.autocomplete && onTop(ctx.field) &&
     (!ctx.form || (safeForm(ctx.form) && sameFormState(ctx)));
 }
 function submitCandidate(ctx) {
   if (ctx.usernameOnly || !unchanged(ctx) || !ctx.form) return null;
   const form=ctx.form;
   const controls=Array.from(formElements.call(form));
   const passwords=controls.filter(el=>el instanceof HTMLInputElement && el.type==="password");
   if (passwords.length!==1 || passwords[0]!==ctx.field || controls.some(el=>clean(el.autocomplete)==="new-password" || clean(el.autocomplete)==="one-time-code")) return null;
   const possible=controls.filter(el=>(el instanceof HTMLButtonElement && el.type==="submit") || (el instanceof HTMLInputElement && el.type==="submit"));
   const candidates=possible.filter(el=>visible(el) && onTop(el) && !el.disabled && el.getAttribute("aria-disabled")!=="true");
   if (candidates.length!==1) return null;
   const b=candidates[0];
   const label=attr(b,"aria-label") || (b instanceof HTMLInputElement ? b.value : b.textContent);
   if (!isSignInLabel(label) || !safeForm(form,b,true)) return null;
   const method=clean(attr(b,"formmethod") || attr(form,"method") || "get");
   if (method!=="post" || form.noValidate || b.formNoValidate) return null;
   return b;
 }
 // One-time-code fields. Conservative: explicit autocomplete, or a strong name/label hint.
 const otpHint=/(^|[^a-z])(otp|totp|2fa|mfa|one[\s_-]?time|verification[\s_-]?code|security[\s_-]?code|auth(entication|enticator)?[\s_-]?code|two[\s_-]?factor|6[\s_-]?digit)/i;
 const otpTypes=new Set(["text","tel","number",""]);
 function otpText(el){
   const labels=Array.from(el.labels||[]).slice(0,4).map(l=>String(l.textContent||"").slice(0,HINT_TEXT_MAX)).join(" ");
   return hintText([el.name,el.id,el.placeholder,el.getAttribute("aria-label"),labels]);
 }
 // Split inputs: one character per box. A box has maxlength 1, or no
 // maxlength and a small, roughly square shape (pages that move the caret in
 // script often leave maxlength out). Password-type boxes count too.
 const boxTypes=new Set(["text","tel","number","password",""]);
 function narrow(el){
   const r=el.getBoundingClientRect();
   return r.width>0 && r.width<=72 && r.width<=r.height*1.75;
 }
 function oneChar(el){
   return el instanceof HTMLInputElement && boxTypes.has(el.type) && (el.maxLength===1 || (el.maxLength<0 && narrow(el)));
 }
 // The whole group of boxes a box belongs to (3 to 12, any code length), or
 // null. Callers keep every button off these boxes except the one-time-code
 // button on the first box of a 6 to 8 box group.
 function splitBoxes(el){
   if (!oneChar(el) || !el.parentElement) return null;
   let best=null, root=el.parentElement;
   for (let i=0;i<4 && root;i++,root=root.parentElement){
     const boxes=Array.from(root.querySelectorAll("input")).filter(x=>oneChar(x) && visible(x));
     if (boxes.length>12) break;
     if (boxes.length>=3 && (!best || boxes.length>best.length)) best=boxes;
     if (best && best.length>=6) break;
   }
   return best;
 }
 function otpBoxes(el){
   const boxes=splitBoxes(el);
   return boxes && boxes.length>=6 && boxes.length<=8 ? boxes : null;
 }
 const digitBox=b=>b.type==="tel" || b.type==="number" || /^(numeric|decimal)$/.test(clean(b.inputMode)) || /\\d|0-9/.test(b.getAttribute("pattern")||"");
 function otpField(el){
   if (!(el instanceof HTMLInputElement) || !visible(el)) return false;
   const group=splitBoxes(el);
   if (group) {
     // Only the first box of a 6 to 8 box group carries the button.
     if (group.length<6 || group.length>8 || group[0]!==el) return false;
     return group.some(b=>clean(b.autocomplete)==="one-time-code") || otpHint.test(otpText(el)) || group.every(digitBox);
   }
   if (!otpTypes.has(el.type)) return false;
   const ac=clean(el.autocomplete);
   if (ac==="one-time-code") return true;
   if (ac==="username" || ac==="email" || ac.startsWith("cc-")) return false;
   if (el.maxLength>0 && (el.maxLength<6 || el.maxLength>8)) return false;
   return otpHint.test(otpText(el));
 }
 // ---- Sign-in name fields on a page that asks for the name first and the
 // password on the next step. autocomplete=username is authoritative. Without
 // it the field must be the only text field of its form (or page), look like
 // an email / user name field, and sit on a sign-in page or in a form whose
 // only submit button is labelled as sign-in.
 const idTypes=new Set(["text","email",""]);
 const idHint=/(^|[^a-z])(user(name|[\s_-]?id)?|log[\s_-]?in|e[\s_-]?mail|identifier|account|u[zż]ytkownik|benutzer(name)?|utilisateur|identifiant|usuario|correo|utente|gebruiker(snaam)?)/i;
 const signInPlace=/(^|[/._-])(log[-_]?[io]n|sign[-_]?[io]n|sso|auth|authenticate|authentication|session|identity|accounts?|id|zaloguj|logowanie|anmelden|connexion|acceso|accedi|inloggen)([/._-]|$)/i;
 function ownScope(el){ return el.form || el.getRootNode(); }
 function loginIdField(el){
   if (!(el instanceof HTMLInputElement) || !idTypes.has(el.type) || !visible(el)) return false;
   const scope=ownScope(el);
   if (typeof scope.querySelectorAll!=="function") return false;
   const mine=selector=>Array.from(scope.querySelectorAll(selector)).filter(x=>ownScope(x)===scope && visible(x));
   const tokens=clean(el.autocomplete).split(" ");
   if (tokens.includes("username")) return mine('input[type="password"]').length===0;
   if (tokens.includes("one-time-code") || tokens.some(t=>t.startsWith("cc-"))) return false;
   if (!(el.type==="email" || tokens.includes("email") || idHint.test(otpText(el)))) return false;
   if (/^(combobox|searchbox)$/i.test(el.getAttribute("role")||"") || el.closest('[role="search"]')) return false;
   if (signUpPath.test(location.pathname)) return false;
   let signIn=signInPlace.test(location.pathname) || signInPlace.test(location.hostname.split(".")[0]);
   if (!signIn && el.form) {
     const buttons=formSubmitters(el.form).filter(visible);
     signIn=buttons.length===1 && isSignInLabel(attr(buttons[0],"aria-label") || (buttons[0] instanceof HTMLInputElement ? buttons[0].value : buttons[0].textContent));
   }
   if (!signIn) return false;
   if (splitBoxes(el) || otpField(el)) return false;
   if (mine('input[type="password"]').length) return false;
   const texts=mine("input").filter(x=>idTypes.has(x.type) || x.type==="tel" || x.type==="number");
   return texts.length===1 && texts[0]===el;
 }
 function otpSnapshot(field){
   if (!onTop(field) || !otpField(field)) throw new Error(tr("err_code_field_hidden"));
   const form=field.form;
   if (form && !safeForm(form)) throw new Error(tr("err_form_other_origin"));
   return {field,form,origin:location.origin,type:field.type,autocomplete:field.autocomplete,usernameOnly:true,boxes:otpBoxes(field),...formState(form)};
 }
 // ---- Payment cards. Explicit HTML autocomplete tokens are authoritative.
 // Name/id/label heuristics cover only number, expiry and CVV (plus the
 // cardholder name when it is unmistakable), and only inside a scope that
 // already has a card-number-like field: a lone "expiry" or "security code"
 // field never makes a payment form on its own.
 const CARD_TOKENS=new Set(["cc-name","cc-number","cc-exp","cc-exp-month","cc-exp-year","cc-csc","cc-type"]);
 const CARD_SELECT_TOKENS=new Set(["cc-exp-month","cc-exp-year","cc-type"]);
 const cardTextTypes=new Set(["text","tel","number",""]);
 const cardHints=[
   ["cc-number",/(^|[^a-z])((card|cc|credit|debit)[\s_-]*(number|num|no|nr)|ccnum|ccnumber|cardnumber|cardnum)($|[^a-z])/i],
   ["cc-exp-month",/(^|[^a-z])((exp(iry|iration)?|cc|card)[\s_-]*(date[\s_-]*)?(month|mm)|expmonth|exp_month|ccmonth)($|[^a-z])/i],
   ["cc-exp-year",/(^|[^a-z])((exp(iry|iration)?|cc|card)[\s_-]*(date[\s_-]*)?(year|yy|yyyy)|expyear|exp_year|ccyear)($|[^a-z])/i],
   ["cc-exp",/(^|[^a-z])((card|cc)?[\s_-]*exp(iry|iration|ires)?([\s_-]*date)?|mm[\s/_-]*yy(yy)?)($|[^a-z])/i],
   ["cc-csc",/(^|[^a-z])(cvv2?|cvc2?|cvn|csc|cid|security[\s_-]?code|card[\s_-]?(verification|security)[\s_-]?(code|value|number)?)($|[^a-z])/i],
   ["cc-name",/(^|[^a-z])(card[\s_-]?holder|name[\s_-]?on[\s_-]?card|(cc|card)[\s_-]?name)($|[^a-z])/i],
 ];
 function cardText(el){
   const labels=Array.from(el.labels||[]).slice(0,4).map(l=>String(l.textContent||"").slice(0,HINT_TEXT_MAX)).join(" ");
   return hintText([el.name,el.id,el.getAttribute("placeholder"),el.getAttribute("aria-label"),labels]);
 }
 // The card token of one control, or null. Heuristics run only when asked.
 function cardToken(el, heuristic=false) {
   const isInput=el instanceof HTMLInputElement, isSelect=el instanceof HTMLSelectElement;
   if (!isInput && !isSelect) return null;
   if (isInput && !cardTextTypes.has(el.type)) return null;
   const tokens=clean(String(el.autocomplete||"").slice(0,HINT_TEXT_MAX)).split(/\s+/).filter(Boolean);
   const explicit=tokens.find(t=>CARD_TOKENS.has(t));
   if (explicit) return isSelect && !CARD_SELECT_TOKENS.has(explicit) ? null : explicit;
   // Any other declared purpose (username, email, cc-given-name, ...) excludes the control.
   if (tokens.some(t=>t!=="on" && t!=="off" && !/^section-/.test(t) && t!=="billing" && t!=="shipping")) return null;
   if (!heuristic) return null;
   const text=cardText(el);
   for (const [token,pattern] of cardHints) {
     if (!pattern.test(text)) continue;
     if (isSelect && !CARD_SELECT_TOKENS.has(token)) return null;
     return token;
   }
   return null;
 }
 // The scope a card field belongs to: its form, else its document or shadow root.
 function cardScope(el){ return el.form || el.getRootNode(); }
 // token -> visible controls inside one scope. Hidden duplicates (mobile /
 // desktop variants) are left out so that one visible control per token remains.
 function cardFieldMap(scope) {
   const controls=queryAll("input,select",scope).filter(visible);
   const hasNumber=controls.some(c=>cardToken(c,true)==="cc-number");
   const map={};
   for (const c of controls) { const t=cardToken(c,hasNumber); if (t) (map[t] ??= []).push(c); }
   return map;
 }
 function cardSnapshot(field) {
   const scope=cardScope(field);
   const map=cardFieldMap(scope);
   if (!onTop(field) || !(map["cc-number"]||[]).includes(field)) throw new Error(tr("err_card_field_hidden"));
   const form=field.form;
   if (form && !safeForm(form)) throw new Error(tr("err_form_other_origin"));
   const tokens=Object.keys(map).filter(t=>map[t].length===1 && onTop(map[t][0]));
   return {field,form,scope,origin:location.origin,type:field.type,autocomplete:field.autocomplete,name:field.name,id:field.id,tokens,...formState(form)};
 }
 function cardUnchanged(ctx) {
   return ctx.origin===location.origin && document.visibilityState==="visible" && ctx.field.isConnected &&
     ctx.field.form===ctx.form && ctx.field.type===ctx.type && ctx.field.autocomplete===ctx.autocomplete &&
     ctx.field.name===ctx.name && ctx.field.id===ctx.id && onTop(ctx.field) &&
     (!ctx.form || (safeForm(ctx.form) && sameFormState(ctx)));
 }
 // Expiry presentation of a single text field. The broker releases MM/YYYY;
 // the page's placeholder, label, pattern or maxlength decides MM/YY vs
 // MM/YYYY and the separator. Without any hint MM/YY is the web default.
 function cardExpiryShape(field) {
   const hint=clean([field.getAttribute("placeholder"),field.getAttribute("aria-label"),field.getAttribute("pattern"),field.getAttribute("data-format"),
     Array.from(field.labels||[]).map(l=>l.textContent).join(" ")].join(" "));
   const max=field.maxLength>0?field.maxLength:0;
   const year=(/y{4}|a{4}|j{4}/.test(hint) || /\d{2}\s*[/ -]\s*\d{4}/.test(hint) || max===6 || max===7) ? 4 : 2;
   let separator="/";
   if (max===4 || max===6) separator="";
   else if (/m{2}\s*-\s*[ya]{2}/.test(hint) || /\d{2}-\d{2}/.test(hint)) separator="-";
   else if (/m{2} [ya]{2}/.test(hint)) separator=" ";
   return {year,separator};
 }
 function cardExpiryParts(value) {
   const m=/^\s*(\d{1,2})\s*[/\-. ]\s*(\d{2}|\d{4})\s*$/.exec(String(value||""));
   if (!m) return null;
   const month=m[1].padStart(2,"0");
   const year=m[2].length===2?`20${m[2]}`:m[2];
   return {month,year};
 }
 function formatCardExpiry(value, field) {
   const parts=cardExpiryParts(value);
   if (!parts) return null;
   const shape=cardExpiryShape(field);
   return `${parts.month}${shape.separator}${shape.year===2?parts.year.slice(-2):parts.year}`;
 }
 function formatCardYear(value, field) {
   const raw=String(value||"").trim();
   if (!/^\d{2}$|^\d{4}$/.test(raw)) return null;
   const full=raw.length===2?`20${raw}`:raw;
   const hint=clean([field.getAttribute("placeholder"),field.getAttribute("aria-label")].join(" "));
   const two=field.maxLength===2 || /(^|[^y])yy($|[^y])/.test(hint);
   return two?full.slice(-2):full;
 }
 function formatCardMonth(value) {
   const raw=String(value||"").trim();
   if (!/^\d{1,2}$/.test(raw)) return null;
   return raw.padStart(2,"0");
 }
 // Option whose value or text equals one of the candidates (case-insensitive).
 function cardSelectOption(select, candidates) {
   const wanted=new Set(candidates.map(c=>clean(c)));
   return Array.from(select.options).find(o=>wanted.has(clean(o.value)) || wanted.has(clean(o.textContent))) || null;
 }
 const api={setSite,visible,clipHides,clipPathHides,onTop,topLayerCover,currentPassword,newPassword,safeForm,formState,sameFormState,snapshot,unchanged,submitCandidate,otpField,otpBoxes,splitBoxes,loginIdField,otpSnapshot,queryAll,shadowRoots,isSignInLabel,
   cardToken,cardScope,cardFieldMap,cardSnapshot,cardUnchanged,cardExpiryShape,cardExpiryParts,formatCardExpiry,formatCardYear,formatCardMonth,cardSelectOption,CARD_TOKENS};
 globalThis.LGKLoginSafety=api;
})();
