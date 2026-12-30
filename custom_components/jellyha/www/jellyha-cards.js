if (typeof window < "u") {
  const e = window;
  e.__jellyha_element_cache = e.__jellyha_element_cache || /* @__PURE__ */ new Map();
  const t = e.__jellyha_element_cache, i = (o) => {
    if (!(!o || typeof o.define != "function" || typeof o.get != "function")) {
      for (const [r, n] of t.entries())
        if (!o.get(r))
          try {
            o.define(r, n.constructor, n.options);
          } catch {
          }
    }
  }, a = (o) => {
    if (!o || o.__jellyha_wrapped)
      return;
    o.__jellyha_wrapped = !0;
    const r = o.define.bind(o), n = o.get.bind(o);
    o.define = function(c, h, u) {
      if (!(typeof c == "string" && c.startsWith("jellyha-") && (t.set(c.toLowerCase(), { constructor: h, options: u }), n(c))))
        return r(c, h, u);
    }, o.get = function(c) {
      const h = n(c);
      if (h)
        return h;
      if (typeof c == "string" && c.startsWith("jellyha-")) {
        const u = t.get(c.toLowerCase());
        if (u) {
          try {
            r(c, u.constructor, u.options);
          } catch {
          }
          return n(c) || u.constructor;
        }
      }
    };
  };
  if (typeof window.customElements < "u" && a(window.customElements), !e.__jellyha_def_hooked) {
    e.__jellyha_def_hooked = !0;
    const o = Object.defineProperty;
    Object.defineProperty = function(r, n, c) {
      const h = o.call(Object, r, n, c);
      return r === window && n === "customElements" && c && c.value && (a(c.value), i(c.value)), h;
    };
  }
  ["home-assistant", "hc-main"].forEach((o) => {
    typeof window.customElements < "u" && typeof window.customElements.whenDefined == "function" && window.customElements.whenDefined(o).then(() => {
      typeof window.customElements < "u" && (a(window.customElements), i(window.customElements));
    }).catch(() => {
    });
  }), [100, 500, 1500, 3e3].forEach((o) => {
    setTimeout(() => {
      typeof window.customElements < "u" && (a(window.customElements), i(window.customElements));
    }, o);
  });
}
/**
 * @license
 * Copyright 2019 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const Pt = globalThis, Ft = Pt.ShadowRoot && (Pt.ShadyCSS === void 0 || Pt.ShadyCSS.nativeShadow) && "adoptedStyleSheets" in Document.prototype && "replace" in CSSStyleSheet.prototype, Ht = Symbol(), oi = /* @__PURE__ */ new WeakMap();
let $i = class {
  constructor(t, i, a) {
    if (this._$cssResult$ = !0, a !== Ht) throw Error("CSSResult is not constructable. Use `unsafeCSS` or `css` instead.");
    this.cssText = t, this.t = i;
  }
  get styleSheet() {
    let t = this.o;
    const i = this.t;
    if (Ft && t === void 0) {
      const a = i !== void 0 && i.length === 1;
      a && (t = oi.get(i)), t === void 0 && ((this.o = t = new CSSStyleSheet()).replaceSync(this.cssText), a && oi.set(i, t));
    }
    return t;
  }
  toString() {
    return this.cssText;
  }
};
const ye = (e) => new $i(typeof e == "string" ? e : e + "", void 0, Ht), re = (e, ...t) => {
  const i = e.length === 1 ? e[0] : t.reduce((a, s, o) => a + ((r) => {
    if (r._$cssResult$ === !0) return r.cssText;
    if (typeof r == "number") return r;
    throw Error("Value passed to 'css' function must be a 'css' function result: " + r + ". Use 'unsafeCSS' to pass non-literal values, but take care to ensure page security.");
  })(s) + e[o + 1], e[0]);
  return new $i(i, e, Ht);
}, Hi = (e, t) => {
  if (Ft) e.adoptedStyleSheets = t.map((i) => i instanceof CSSStyleSheet ? i : i.styleSheet);
  else for (const i of t) {
    const a = document.createElement("style"), s = Pt.litNonce;
    s !== void 0 && a.setAttribute("nonce", s), a.textContent = i.cssText, e.appendChild(a);
  }
}, ri = Ft ? (e) => e : (e) => e instanceof CSSStyleSheet ? ((t) => {
  let i = "";
  for (const a of t.cssRules) i += a.cssText;
  return ye(i);
})(e) : e;
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const { is: qi, defineProperty: Vi, getOwnPropertyDescriptor: Wi, getOwnPropertyNames: Ji, getOwnPropertySymbols: Gi, getPrototypeOf: Yi } = Object, Et = globalThis, ni = Et.trustedTypes, Ki = ni ? ni.emptyScript : "", Xi = Et.reactiveElementPolyfillSupport, ot = (e, t) => e, jt = { toAttribute(e, t) {
  switch (t) {
    case Boolean:
      e = e ? Ki : null;
      break;
    case Object:
    case Array:
      e = e == null ? e : JSON.stringify(e);
  }
  return e;
}, fromAttribute(e, t) {
  let i = e;
  switch (t) {
    case Boolean:
      i = e !== null;
      break;
    case Number:
      i = e === null ? null : Number(e);
      break;
    case Object:
    case Array:
      try {
        i = JSON.parse(e);
      } catch {
        i = null;
      }
  }
  return i;
} }, qt = (e, t) => !qi(e, t), li = { attribute: !0, type: String, converter: jt, reflect: !1, useDefault: !1, hasChanged: qt };
Symbol.metadata ??= Symbol("metadata"), Et.litPropertyMetadata ??= /* @__PURE__ */ new WeakMap();
let Ue = class extends HTMLElement {
  static addInitializer(t) {
    this._$Ei(), (this.l ??= []).push(t);
  }
  static get observedAttributes() {
    return this.finalize(), this._$Eh && [...this._$Eh.keys()];
  }
  static createProperty(t, i = li) {
    if (i.state && (i.attribute = !1), this._$Ei(), this.prototype.hasOwnProperty(t) && ((i = Object.create(i)).wrapped = !0), this.elementProperties.set(t, i), !i.noAccessor) {
      const a = Symbol(), s = this.getPropertyDescriptor(t, a, i);
      s !== void 0 && Vi(this.prototype, t, s);
    }
  }
  static getPropertyDescriptor(t, i, a) {
    const { get: s, set: o } = Wi(this.prototype, t) ?? { get() {
      return this[i];
    }, set(r) {
      this[i] = r;
    } };
    return { get: s, set(r) {
      const n = s?.call(this);
      o?.call(this, r), this.requestUpdate(t, n, a);
    }, configurable: !0, enumerable: !0 };
  }
  static getPropertyOptions(t) {
    return this.elementProperties.get(t) ?? li;
  }
  static _$Ei() {
    if (this.hasOwnProperty(ot("elementProperties"))) return;
    const t = Yi(this);
    t.finalize(), t.l !== void 0 && (this.l = [...t.l]), this.elementProperties = new Map(t.elementProperties);
  }
  static finalize() {
    if (this.hasOwnProperty(ot("finalized"))) return;
    if (this.finalized = !0, this._$Ei(), this.hasOwnProperty(ot("properties"))) {
      const i = this.properties, a = [...Ji(i), ...Gi(i)];
      for (const s of a) this.createProperty(s, i[s]);
    }
    const t = this[Symbol.metadata];
    if (t !== null) {
      const i = litPropertyMetadata.get(t);
      if (i !== void 0) for (const [a, s] of i) this.elementProperties.set(a, s);
    }
    this._$Eh = /* @__PURE__ */ new Map();
    for (const [i, a] of this.elementProperties) {
      const s = this._$Eu(i, a);
      s !== void 0 && this._$Eh.set(s, i);
    }
    this.elementStyles = this.finalizeStyles(this.styles);
  }
  static finalizeStyles(t) {
    const i = [];
    if (Array.isArray(t)) {
      const a = new Set(t.flat(1 / 0).reverse());
      for (const s of a) i.unshift(ri(s));
    } else t !== void 0 && i.push(ri(t));
    return i;
  }
  static _$Eu(t, i) {
    const a = i.attribute;
    return a === !1 ? void 0 : typeof a == "string" ? a : typeof t == "string" ? t.toLowerCase() : void 0;
  }
  constructor() {
    super(), this._$Ep = void 0, this.isUpdatePending = !1, this.hasUpdated = !1, this._$Em = null, this._$Ev();
  }
  _$Ev() {
    this._$ES = new Promise((t) => this.enableUpdating = t), this._$AL = /* @__PURE__ */ new Map(), this._$E_(), this.requestUpdate(), this.constructor.l?.forEach((t) => t(this));
  }
  addController(t) {
    (this._$EO ??= /* @__PURE__ */ new Set()).add(t), this.renderRoot !== void 0 && this.isConnected && t.hostConnected?.();
  }
  removeController(t) {
    this._$EO?.delete(t);
  }
  _$E_() {
    const t = /* @__PURE__ */ new Map(), i = this.constructor.elementProperties;
    for (const a of i.keys()) this.hasOwnProperty(a) && (t.set(a, this[a]), delete this[a]);
    t.size > 0 && (this._$Ep = t);
  }
  createRenderRoot() {
    const t = this.shadowRoot ?? this.attachShadow(this.constructor.shadowRootOptions);
    return Hi(t, this.constructor.elementStyles), t;
  }
  connectedCallback() {
    this.renderRoot ??= this.createRenderRoot(), this.enableUpdating(!0), this._$EO?.forEach((t) => t.hostConnected?.());
  }
  enableUpdating(t) {
  }
  disconnectedCallback() {
    this._$EO?.forEach((t) => t.hostDisconnected?.());
  }
  attributeChangedCallback(t, i, a) {
    this._$AK(t, a);
  }
  _$ET(t, i) {
    const a = this.constructor.elementProperties.get(t), s = this.constructor._$Eu(t, a);
    if (s !== void 0 && a.reflect === !0) {
      const o = (a.converter?.toAttribute !== void 0 ? a.converter : jt).toAttribute(i, a.type);
      this._$Em = t, o == null ? this.removeAttribute(s) : this.setAttribute(s, o), this._$Em = null;
    }
  }
  _$AK(t, i) {
    const a = this.constructor, s = a._$Eh.get(t);
    if (s !== void 0 && this._$Em !== s) {
      const o = a.getPropertyOptions(s), r = typeof o.converter == "function" ? { fromAttribute: o.converter } : o.converter?.fromAttribute !== void 0 ? o.converter : jt;
      this._$Em = s;
      const n = r.fromAttribute(i, o.type);
      this[s] = n ?? this._$Ej?.get(s) ?? n, this._$Em = null;
    }
  }
  requestUpdate(t, i, a, s = !1, o) {
    if (t !== void 0) {
      const r = this.constructor;
      if (s === !1 && (o = this[t]), a ??= r.getPropertyOptions(t), !((a.hasChanged ?? qt)(o, i) || a.useDefault && a.reflect && o === this._$Ej?.get(t) && !this.hasAttribute(r._$Eu(t, a)))) return;
      this.C(t, i, a);
    }
    this.isUpdatePending === !1 && (this._$ES = this._$EP());
  }
  C(t, i, { useDefault: a, reflect: s, wrapped: o }, r) {
    a && !(this._$Ej ??= /* @__PURE__ */ new Map()).has(t) && (this._$Ej.set(t, r ?? i ?? this[t]), o !== !0 || r !== void 0) || (this._$AL.has(t) || (this.hasUpdated || a || (i = void 0), this._$AL.set(t, i)), s === !0 && this._$Em !== t && (this._$Eq ??= /* @__PURE__ */ new Set()).add(t));
  }
  async _$EP() {
    this.isUpdatePending = !0;
    try {
      await this._$ES;
    } catch (i) {
      Promise.reject(i);
    }
    const t = this.scheduleUpdate();
    return t != null && await t, !this.isUpdatePending;
  }
  scheduleUpdate() {
    return this.performUpdate();
  }
  performUpdate() {
    if (!this.isUpdatePending) return;
    if (!this.hasUpdated) {
      if (this.renderRoot ??= this.createRenderRoot(), this._$Ep) {
        for (const [s, o] of this._$Ep) this[s] = o;
        this._$Ep = void 0;
      }
      const a = this.constructor.elementProperties;
      if (a.size > 0) for (const [s, o] of a) {
        const { wrapped: r } = o, n = this[s];
        r !== !0 || this._$AL.has(s) || n === void 0 || this.C(s, void 0, o, n);
      }
    }
    let t = !1;
    const i = this._$AL;
    try {
      t = this.shouldUpdate(i), t ? (this.willUpdate(i), this._$EO?.forEach((a) => a.hostUpdate?.()), this.update(i)) : this._$EM();
    } catch (a) {
      throw t = !1, this._$EM(), a;
    }
    t && this._$AE(i);
  }
  willUpdate(t) {
  }
  _$AE(t) {
    this._$EO?.forEach((i) => i.hostUpdated?.()), this.hasUpdated || (this.hasUpdated = !0, this.firstUpdated(t)), this.updated(t);
  }
  _$EM() {
    this._$AL = /* @__PURE__ */ new Map(), this.isUpdatePending = !1;
  }
  get updateComplete() {
    return this.getUpdateComplete();
  }
  getUpdateComplete() {
    return this._$ES;
  }
  shouldUpdate(t) {
    return !0;
  }
  update(t) {
    this._$Eq &&= this._$Eq.forEach((i) => this._$ET(i, this[i])), this._$EM();
  }
  updated(t) {
  }
  firstUpdated(t) {
  }
};
Ue.elementStyles = [], Ue.shadowRootOptions = { mode: "open" }, Ue[ot("elementProperties")] = /* @__PURE__ */ new Map(), Ue[ot("finalized")] = /* @__PURE__ */ new Map(), Xi?.({ ReactiveElement: Ue }), (Et.reactiveElementVersions ??= []).push("2.1.2");
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const Vt = globalThis, di = (e) => e, At = Vt.trustedTypes, ci = At ? At.createPolicy("lit-html", { createHTML: (e) => e }) : void 0, Si = "$lit$", ve = `lit$${Math.random().toFixed(9).slice(2)}$`, Ci = "?" + ve, Zi = `<${Ci}>`, Ee = document, rt = () => Ee.createComment(""), nt = (e) => e === null || typeof e != "object" && typeof e != "function", Wt = Array.isArray, Qi = (e) => Wt(e) || typeof e?.[Symbol.iterator] == "function", Dt = `[ 	
\f\r]`, it = /<(?:(!--|\/[^a-zA-Z])|(\/?[a-zA-Z][^>\s]*)|(\/?$))/g, pi = /-->/g, hi = />/g, Pe = RegExp(`>|${Dt}(?:([^\\s"'>=/]+)(${Dt}*=${Dt}*(?:[^ 	
\f\r"'\`<>=]|("|')|))|$)`, "g"), ui = /'/g, _i = /"/g, Pi = /^(?:script|style|textarea|title)$/i, ea = (e) => (t, ...i) => ({ _$litType$: e, strings: t, values: i }), l = ea(1), He = Symbol.for("lit-noChange"), p = Symbol.for("lit-nothing"), gi = /* @__PURE__ */ new WeakMap(), je = Ee.createTreeWalker(Ee, 129);
function Ti(e, t) {
  if (!Wt(e) || !e.hasOwnProperty("raw")) throw Error("invalid template strings array");
  return ci !== void 0 ? ci.createHTML(t) : t;
}
const ta = (e, t) => {
  const i = e.length - 1, a = [];
  let s, o = t === 2 ? "<svg>" : t === 3 ? "<math>" : "", r = it;
  for (let n = 0; n < i; n++) {
    const c = e[n];
    let h, u, _ = -1, m = 0;
    for (; m < c.length && (r.lastIndex = m, u = r.exec(c), u !== null); ) m = r.lastIndex, r === it ? u[1] === "!--" ? r = pi : u[1] !== void 0 ? r = hi : u[2] !== void 0 ? (Pi.test(u[2]) && (s = RegExp("</" + u[2], "g")), r = Pe) : u[3] !== void 0 && (r = Pe) : r === Pe ? u[0] === ">" ? (r = s ?? it, _ = -1) : u[1] === void 0 ? _ = -2 : (_ = r.lastIndex - u[2].length, h = u[1], r = u[3] === void 0 ? Pe : u[3] === '"' ? _i : ui) : r === _i || r === ui ? r = Pe : r === pi || r === hi ? r = it : (r = Pe, s = void 0);
    const g = r === Pe && e[n + 1].startsWith("/>") ? " " : "";
    o += r === it ? c + Zi : _ >= 0 ? (a.push(h), c.slice(0, _) + Si + c.slice(_) + ve + g) : c + ve + (_ === -2 ? n : g);
  }
  return [Ti(e, o + (e[i] || "<?>") + (t === 2 ? "</svg>" : t === 3 ? "</math>" : "")), a];
};
class lt {
  constructor({ strings: t, _$litType$: i }, a) {
    let s;
    this.parts = [];
    let o = 0, r = 0;
    const n = t.length - 1, c = this.parts, [h, u] = ta(t, i);
    if (this.el = lt.createElement(h, a), je.currentNode = this.el.content, i === 2 || i === 3) {
      const _ = this.el.content.firstChild;
      _.replaceWith(..._.childNodes);
    }
    for (; (s = je.nextNode()) !== null && c.length < n; ) {
      if (s.nodeType === 1) {
        if (s.hasAttributes()) for (const _ of s.getAttributeNames()) if (_.endsWith(Si)) {
          const m = u[r++], g = s.getAttribute(_).split(ve), b = /([.?@])?(.*)/.exec(m);
          c.push({ type: 1, index: o, name: b[2], strings: g, ctor: b[1] === "." ? aa : b[1] === "?" ? sa : b[1] === "@" ? oa : Mt }), s.removeAttribute(_);
        } else _.startsWith(ve) && (c.push({ type: 6, index: o }), s.removeAttribute(_));
        if (Pi.test(s.tagName)) {
          const _ = s.textContent.split(ve), m = _.length - 1;
          if (m > 0) {
            s.textContent = At ? At.emptyScript : "";
            for (let g = 0; g < m; g++) s.append(_[g], rt()), je.nextNode(), c.push({ type: 2, index: ++o });
            s.append(_[m], rt());
          }
        }
      } else if (s.nodeType === 8) if (s.data === Ci) c.push({ type: 2, index: o });
      else {
        let _ = -1;
        for (; (_ = s.data.indexOf(ve, _ + 1)) !== -1; ) c.push({ type: 7, index: o }), _ += ve.length - 1;
      }
      o++;
    }
  }
  static createElement(t, i) {
    const a = Ee.createElement("template");
    return a.innerHTML = t, a;
  }
}
function qe(e, t, i = e, a) {
  if (t === He) return t;
  let s = a !== void 0 ? i._$Co?.[a] : i._$Cl;
  const o = nt(t) ? void 0 : t._$litDirective$;
  return s?.constructor !== o && (s?._$AO?.(!1), o === void 0 ? s = void 0 : (s = new o(e), s._$AT(e, i, a)), a !== void 0 ? (i._$Co ??= [])[a] = s : i._$Cl = s), s !== void 0 && (t = qe(e, s._$AS(e, t.values), s, a)), t;
}
class ia {
  constructor(t, i) {
    this._$AV = [], this._$AN = void 0, this._$AD = t, this._$AM = i;
  }
  get parentNode() {
    return this._$AM.parentNode;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  u(t) {
    const { el: { content: i }, parts: a } = this._$AD, s = (t?.creationScope ?? Ee).importNode(i, !0);
    je.currentNode = s;
    let o = je.nextNode(), r = 0, n = 0, c = a[0];
    for (; c !== void 0; ) {
      if (r === c.index) {
        let h;
        c.type === 2 ? h = new ut(o, o.nextSibling, this, t) : c.type === 1 ? h = new c.ctor(o, c.name, c.strings, this, t) : c.type === 6 && (h = new ra(o, this, t)), this._$AV.push(h), c = a[++n];
      }
      r !== c?.index && (o = je.nextNode(), r++);
    }
    return je.currentNode = Ee, s;
  }
  p(t) {
    let i = 0;
    for (const a of this._$AV) a !== void 0 && (a.strings !== void 0 ? (a._$AI(t, a, i), i += a.strings.length - 2) : a._$AI(t[i])), i++;
  }
}
class ut {
  get _$AU() {
    return this._$AM?._$AU ?? this._$Cv;
  }
  constructor(t, i, a, s) {
    this.type = 2, this._$AH = p, this._$AN = void 0, this._$AA = t, this._$AB = i, this._$AM = a, this.options = s, this._$Cv = s?.isConnected ?? !0;
  }
  get parentNode() {
    let t = this._$AA.parentNode;
    const i = this._$AM;
    return i !== void 0 && t?.nodeType === 11 && (t = i.parentNode), t;
  }
  get startNode() {
    return this._$AA;
  }
  get endNode() {
    return this._$AB;
  }
  _$AI(t, i = this) {
    t = qe(this, t, i), nt(t) ? t === p || t == null || t === "" ? (this._$AH !== p && this._$AR(), this._$AH = p) : t !== this._$AH && t !== He && this._(t) : t._$litType$ !== void 0 ? this.$(t) : t.nodeType !== void 0 ? this.T(t) : Qi(t) ? this.k(t) : this._(t);
  }
  O(t) {
    return this._$AA.parentNode.insertBefore(t, this._$AB);
  }
  T(t) {
    this._$AH !== t && (this._$AR(), this._$AH = this.O(t));
  }
  _(t) {
    this._$AH !== p && nt(this._$AH) ? this._$AA.nextSibling.data = t : this.T(Ee.createTextNode(t)), this._$AH = t;
  }
  $(t) {
    const { values: i, _$litType$: a } = t, s = typeof a == "number" ? this._$AC(t) : (a.el === void 0 && (a.el = lt.createElement(Ti(a.h, a.h[0]), this.options)), a);
    if (this._$AH?._$AD === s) this._$AH.p(i);
    else {
      const o = new ia(s, this), r = o.u(this.options);
      o.p(i), this.T(r), this._$AH = o;
    }
  }
  _$AC(t) {
    let i = gi.get(t.strings);
    return i === void 0 && gi.set(t.strings, i = new lt(t)), i;
  }
  k(t) {
    Wt(this._$AH) || (this._$AH = [], this._$AR());
    const i = this._$AH;
    let a, s = 0;
    for (const o of t) s === i.length ? i.push(a = new ut(this.O(rt()), this.O(rt()), this, this.options)) : a = i[s], a._$AI(o), s++;
    s < i.length && (this._$AR(a && a._$AB.nextSibling, s), i.length = s);
  }
  _$AR(t = this._$AA.nextSibling, i) {
    for (this._$AP?.(!1, !0, i); t !== this._$AB; ) {
      const a = di(t).nextSibling;
      di(t).remove(), t = a;
    }
  }
  setConnected(t) {
    this._$AM === void 0 && (this._$Cv = t, this._$AP?.(t));
  }
}
class Mt {
  get tagName() {
    return this.element.tagName;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  constructor(t, i, a, s, o) {
    this.type = 1, this._$AH = p, this._$AN = void 0, this.element = t, this.name = i, this._$AM = s, this.options = o, a.length > 2 || a[0] !== "" || a[1] !== "" ? (this._$AH = Array(a.length - 1).fill(new String()), this.strings = a) : this._$AH = p;
  }
  _$AI(t, i = this, a, s) {
    const o = this.strings;
    let r = !1;
    if (o === void 0) t = qe(this, t, i, 0), r = !nt(t) || t !== this._$AH && t !== He, r && (this._$AH = t);
    else {
      const n = t;
      let c, h;
      for (t = o[0], c = 0; c < o.length - 1; c++) h = qe(this, n[a + c], i, c), h === He && (h = this._$AH[c]), r ||= !nt(h) || h !== this._$AH[c], h === p ? t = p : t !== p && (t += (h ?? "") + o[c + 1]), this._$AH[c] = h;
    }
    r && !s && this.j(t);
  }
  j(t) {
    t === p ? this.element.removeAttribute(this.name) : this.element.setAttribute(this.name, t ?? "");
  }
}
class aa extends Mt {
  constructor() {
    super(...arguments), this.type = 3;
  }
  j(t) {
    this.element[this.name] = t === p ? void 0 : t;
  }
}
class sa extends Mt {
  constructor() {
    super(...arguments), this.type = 4;
  }
  j(t) {
    this.element.toggleAttribute(this.name, !!t && t !== p);
  }
}
class oa extends Mt {
  constructor(t, i, a, s, o) {
    super(t, i, a, s, o), this.type = 5;
  }
  _$AI(t, i = this) {
    if ((t = qe(this, t, i, 0) ?? p) === He) return;
    const a = this._$AH, s = t === p && a !== p || t.capture !== a.capture || t.once !== a.once || t.passive !== a.passive, o = t !== p && (a === p || s);
    s && this.element.removeEventListener(this.name, this, a), o && this.element.addEventListener(this.name, this, t), this._$AH = t;
  }
  handleEvent(t) {
    typeof this._$AH == "function" ? this._$AH.call(this.options?.host ?? this.element, t) : this._$AH.handleEvent(t);
  }
}
class ra {
  constructor(t, i, a) {
    this.element = t, this.type = 6, this._$AN = void 0, this._$AM = i, this.options = a;
  }
  get _$AU() {
    return this._$AM._$AU;
  }
  _$AI(t) {
    qe(this, t);
  }
}
const na = Vt.litHtmlPolyfillSupport;
na?.(lt, ut), (Vt.litHtmlVersions ??= []).push("3.3.2");
const Ie = (e, t, i) => {
  const a = i?.renderBefore ?? t;
  let s = a._$litPart$;
  if (s === void 0) {
    const o = i?.renderBefore ?? null;
    a._$litPart$ = s = new ut(t.insertBefore(rt(), o), o, void 0, i ?? {});
  }
  return s._$AI(e), s;
};
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const Jt = globalThis;
class G extends Ue {
  constructor() {
    super(...arguments), this.renderOptions = { host: this }, this._$Do = void 0;
  }
  createRenderRoot() {
    const t = super.createRenderRoot();
    return this.renderOptions.renderBefore ??= t.firstChild, t;
  }
  update(t) {
    const i = this.render();
    this.hasUpdated || (this.renderOptions.isConnected = this.isConnected), super.update(t), this._$Do = Ie(i, this.renderRoot, this.renderOptions);
  }
  connectedCallback() {
    super.connectedCallback(), this._$Do?.setConnected(!0);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._$Do?.setConnected(!1);
  }
  render() {
    return He;
  }
}
G._$litElement$ = !0, G.finalized = !0, Jt.litElementHydrateSupport?.({ LitElement: G });
const la = Jt.litElementPolyfillSupport;
la?.({ LitElement: G });
(Jt.litElementVersions ??= []).push("4.2.2");
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const ae = (e) => (t, i) => {
  i !== void 0 ? i.addInitializer(() => {
    customElements.define(e, t);
  }) : customElements.define(e, t);
};
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const da = { attribute: !0, type: String, converter: jt, reflect: !1, hasChanged: qt }, ca = (e = da, t, i) => {
  const { kind: a, metadata: s } = i;
  let o = globalThis.litPropertyMetadata.get(s);
  if (o === void 0 && globalThis.litPropertyMetadata.set(s, o = /* @__PURE__ */ new Map()), a === "setter" && ((e = Object.create(e)).wrapped = !0), o.set(i.name, e), a === "accessor") {
    const { name: r } = i;
    return { set(n) {
      const c = t.get.call(this);
      t.set.call(this, n), this.requestUpdate(r, c, e, !0, n);
    }, init(n) {
      return n !== void 0 && this.C(r, void 0, e, n), n;
    } };
  }
  if (a === "setter") {
    const { name: r } = i;
    return function(n) {
      const c = this[r];
      t.call(this, n), this.requestUpdate(r, c, e, !0, n);
    };
  }
  throw Error("Unsupported decorator location: " + a);
};
function B(e) {
  return (t, i) => typeof i == "object" ? ca(e, t, i) : ((a, s, o) => {
    const r = s.hasOwnProperty(o);
    return s.constructor.createProperty(o, a), r ? Object.getOwnPropertyDescriptor(s, o) : void 0;
  })(e, t, i);
}
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
function f(e) {
  return B({ ...e, state: !0, attribute: !1 });
}
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
const pa = (e, t, i) => (i.configurable = !0, i.enumerable = !0, Reflect.decorate && typeof t != "object" && Object.defineProperty(e, t, i), i);
/**
 * @license
 * Copyright 2017 Google LLC
 * SPDX-License-Identifier: BSD-3-Clause
 */
function ha(e, t) {
  return (i, a, s) => {
    const o = (r) => r.renderRoot?.querySelector(e) ?? null;
    return pa(i, a, { get() {
      return o(this);
    } });
  };
}
function Tt(e, t) {
  if (!t || !e.date_added)
    return !1;
  const i = new Date(e.date_added);
  return ((/* @__PURE__ */ new Date()).getTime() - i.getTime()) / (1e3 * 60 * 60 * 24) <= t;
}
function Lt(e, t = "en") {
  try {
    const i = new Date(e);
    return new Intl.DateTimeFormat(t, {
      year: "numeric",
      month: "short",
      day: "numeric"
    }).format(i);
  } catch {
    return e;
  }
}
function xe(e) {
  if (e < 60)
    return `${e}m`;
  const t = Math.floor(e / 60), i = e % 60;
  return i > 0 ? `${t}h ${i}m` : `${t}h`;
}
function F(e, t) {
  if (!e || e.includes("width=")) return e;
  const i = e.includes("?") ? "&" : "?";
  return `${e}${i}width=${t}`;
}
function Ae(e, t) {
  if (!t) return "Run Script";
  const i = t.includes(".") ? t : `script.${t}`, a = e?.states?.[i]?.attributes?.friendly_name;
  if (typeof a == "string" && a.trim())
    return a;
  if (t.includes(".")) {
    const o = e?.states?.[t]?.attributes?.friendly_name;
    if (typeof o == "string" && o.trim())
      return o;
  }
  return (t.includes(".") ? t.split(".").slice(1).join(".") : t).split("_").map((o) => ["on", "in", "at", "to", "for", "a", "an", "the", "and", "or", "of"].includes(o.toLowerCase()) ? o.toLowerCase() : o.toLowerCase() === "tv" ? "TV" : o.charAt(0).toUpperCase() + o.slice(1)).join(" ").replace(/^\w/, (o) => o.toUpperCase());
}
const ua = /* @__PURE__ */ new Set(["year", "runtime", "rating", "genres"]), _a = /* @__PURE__ */ new Set(["user", "device", "client"]), ga = /* @__PURE__ */ new Set(["year", "runtime", "date_added", "rating", "genres"]);
function ji(e) {
  if (Array.isArray(e?.metadata_items))
    return e.metadata_items.filter((i) => ua.has(i));
  const t = [];
  return e?.show_year !== !1 && t.push("year"), e?.show_runtime !== !1 && t.push("runtime"), e?.show_ratings !== !1 && t.push("rating"), e?.show_genres !== !1 && t.push("genres"), t;
}
function Nt(e) {
  if (Array.isArray(e?.session_items))
    return e.session_items.filter((i) => _a.has(i));
  const t = [];
  return e?.show_user !== !1 && t.push("user"), e?.show_device_name === !0 && t.push("device"), e?.show_client !== !1 && t.push("client"), t;
}
function st(e) {
  if (Array.isArray(e?.metadata_items))
    return e.metadata_items.filter((i) => ga.has(i));
  const t = [];
  return e?.show_year !== !1 && t.push("year"), e?.show_runtime !== !1 && t.push("runtime"), e?.show_date_added === !0 && t.push("date_added"), e?.show_ratings !== !1 && e?.show_rating !== !1 && t.push("rating"), e?.show_genres !== !1 && t.push("genres"), t;
}
const xt = {
  en: {
    loading: "Loading…",
    no_media: "No recent media found",
    error: "Error loading media",
    new: "New",
    minutes: "min",
    play: "Play",
    pause: "Pause",
    stop: "Stop",
    previous: "Previous",
    next: "Next",
    nothing_playing: "Nothing is currently playing",
    entity_not_found: "Entity not found",
    rewinding: "REWINDING",
    no_trailer: "No trailer available",
    // Editor
    "editor.entity": "Entity",
    "editor.title": "Title",
    "editor.show_title": "Show Title",
    "editor.show_subtitle": "Show Artist / Series",
    "editor.show_year": "Show Year",
    "editor.show_runtime": "Show Runtime",
    "editor.show_rating": "Show Rating",
    "editor.show_genres": "Show Genre",
    "editor.show_client": "Show Jellyfin Client",
    "editor.show_device_name": "Show Device Name",
    "editor.show_user": "Show User",
    "editor.show_time": "Show Elapsed / Remaining Time",
    "editor.show_background": "Show Background",
    "editor.use_series_image": "Use Series Cover Image",
    "editor.show_media_type_badge": "Show Media Type Badge",
    "editor.badge_style": "Badge Style",
    "editor.badge_style_poster": "Badge on Poster (Default)",
    "editor.badge_style_header": "Badge in Header",
    "editor.badge_style_inline": "Inline with Metadata",
    "editor.badge_style_none": "Hidden",
    "editor.show_watched_status": "Show Watched Status",
    "editor.show_date_added": "Show Date Added",
    "editor.show_description": "Show Description",
    "editor.layout": "Layout",
    "editor.layout_carousel": "Carousel",
    "editor.layout_grid": "Grid",
    "editor.layout_list": "List",
    "editor.layout_featured": "Featured",
    "editor.featured_columns_helper": "Number of side card columns beside the hero poster (1 to 4)",
    "editor.featured_rows": "Rows",
    "editor.featured_rows_helper": "Number of side card rows beside the hero poster (2 or 3)",
    "editor.featured_queue_backdrop": "Show Card Backdrop",
    "editor.featured_queue_backdrop_helper": "Show backdrop fanart in the background of cards",
    "editor.show_card_backdrop": "Show Card Backdrop",
    "editor.show_card_backdrop_helper": "Show backdrop fanart in the background of cards",
    "editor.media_type": "Media Type",
    "editor.media_type_both": "Movies & TV Shows",
    "editor.media_type_movies_episodes": "Movies & Episodes",
    "editor.media_type_movies": "Movies Only",
    "editor.media_type_series": "TV Shows Only",
    "editor.media_type_episodes": "Episodes Only",
    "editor.media_type_next_up": "Next Up",
    "editor.tv_content": "TV Content",
    "editor.tv_content_series": "Shows / Series",
    "editor.tv_content_episodes": "Episodes",
    "editor.items_per_page": "Items Per Page",
    "editor.max_pages": "Max Pages (0 = no limit)",
    "editor.auto_swipe": "Auto Swipe (sec, 0 = off)",
    "editor.new_badge_days": "New Badge Days (0 = off)",
    "editor.click_action": "Single Tap (Click)",
    "editor.hold_action": "Long Press (Hold)",
    "editor.double_tap_action": "Double Tap",
    "editor.action_jellyfin": "Open in Jellyfin",
    "editor.action_play_browser": "Play in Browser",
    "editor.action_play_client": "Play on Jellyfin Client",
    "editor.action_cast": "Cast to Chromecast",
    "editor.action_more_info": "More Information",
    "editor.action_trailer": "Watch Trailer",
    "editor.action_none": "No Action",
    "editor.action_call_service": "Run Script",
    "editor.service_to_call": "Script",
    "editor.service_data": 'Service Data (Optional JSON, e.g. {"player":"tv"})',
    "editor.default_cast_device": "Default Cast Device",
    "editor.default_client_device": "Default Jellyfin Client",
    "editor.no_client_devices_warning": "No Jellyfin client devices configured in the JellyHA integration. Please configure devices in Settings → Devices & services → JellyHA → Configure.",
    "editor.enable_browser_player": 'Enable "Play in Browser"',
    "editor.show_now_playing_overlay": 'Show "Now Playing" Overlay on Posters',
    "editor.enable_custom_play_actions": "Custom Play Actions",
    "editor.custom_play_actions_helper": "When enabled, play targets in the More Info dialog are controlled by modal_play_actions in YAML. You can configure browser playback (type: browser), Cast devices (type: cast), multiple scripts (type: script), or custom labels. When disabled, standard card settings are used.",
    "editor.custom_play_actions_none_configured": "None of the actions have been selected yet. Configure a Cast device, enable browser playback, or configure a Script above, or define custom play targets in YAML under modal_play_actions.",
    "modal.play_on": "Play On",
    "modal.play_on_client": "Play on Client",
    "modal.play_in_browser": "Play in Browser",
    "modal.cancel": "Cancel",
    "editor.metadata_position": "Metadata Position",
    "editor.metadata_below": "Below",
    "editor.metadata_above": "Above",
    "editor.sort_order": "Sort Order",
    "editor.sort_date_added_desc": "Date Added (Newest First)",
    "editor.sort_date_added_asc": "Date Added (Oldest First)",
    "editor.sort_title_asc": "Title (A-Z)",
    "editor.sort_title_desc": "Title (Z-A)",
    "editor.sort_year_desc": "Year (Newest First)",
    "editor.sort_year_asc": "Year (Oldest First)",
    "editor.sort_last_played_desc": "Last Played (Newest First)",
    "editor.sort_last_played_asc": "Last Played (Oldest First)",
    "editor.enable_pagination": "Enable Pagination",
    "editor.show_pagination_dots": "Show Pagination Dots",
    "editor.filter_watch_status": "Filter Watch Status",
    "editor.filter_all": "All",
    "editor.filter_unwatched": "Unwatched",
    "editor.filter_watched": "Watched",
    "editor.filter_favorites": "Filter Favorites",
    "editor.filter_new_items": "Filter New Items",
    "editor.columns": "Columns",
    "editor.rows": "Rows",
    "editor.media_player": "Media Player",
    "editor.now_playing_sensor": "Media Player",
    "editor.auto": "Auto",
    "editor.show_search": "Show Search Bar",
    "editor.show_controls": "Show Playback Controls",
    "editor.horizontal_alignment": "Carousel Alignment",
    "editor.alignment_center": "Center",
    "editor.alignment_left": "Left",
    "editor.subtitles": "Cast Subtitles",
    "editor.subtitles_auto": "Auto (Jellyfin User Profile)",
    "editor.subtitles_none": "None (Disabled)",
    "editor.subtitles_forced_only": "Forced Only",
    "editor.subtitles_custom": "Custom Language List",
    "editor.subtitle_languages": "Cast Subtitle Priority (e.g. sl, en)",
    "editor.idle_section_title": "Ambient Showcase (When Idle)",
    "editor.idle_backdrop_cycle": "Cycle Library Media when Idle",
    "editor.idle_cycle_interval": "Cycle Interval (seconds)",
    "editor.idle_display_mode": "Display Style",
    "editor.idle_display_mode_backdrop": "Full Fanart Backdrop (Screensaver)",
    "editor.idle_display_mode_card": "Card Layout (Poster + Backdrop)",
    "editor.playing_display_mode": "Playback Display Style",
    "editor.playing_display_mode_card": "Card Layout (Poster + Details)",
    "editor.playing_display_mode_full_art": "Full Artwork (Cinematic Hero)",
    "editor.playing_artwork_source": "Playback Artwork Image",
    "editor.playing_artwork_source_backdrop": "Fanart Backdrop",
    "editor.playing_artwork_source_poster": "Poster",
    "editor.playing_artwork_fit": "Artwork Fit",
    "editor.playing_artwork_fit_cover": "Cover (Fill Card)",
    "editor.playing_artwork_fit_contain": "Contain (Fit Whole Image)",
    "editor.idle_media_type": "Media Types to Showcase",
    "editor.idle_content_source": "Content to Showcase",
    "editor.idle_source_random": "Random Library Media",
    "editor.idle_source_recent": "Recently Added",
    "editor.idle_source_latest_movie": "Latest Movie Added",
    "editor.idle_source_latest_episode": "Latest Episode Added",
    "editor.idle_source_latest_both": "Alternating Latest Movie & Episode",
    "editor.idle_recent_limit": "Number of Recent Items",
    "editor.power_section_title": "TV / Display Power",
    "editor.power_entity": "Power Entity (TV, Switch, Script, etc.)",
    "editor.power_entity_helper": "Optional. If not set, the default selected Media Player will be used.",
    "editor.power_state_entity": "Power State Entity (Optional state sensor)",
    "editor.show_power_button": "Show Power Button",
    "editor.stop_on_power_off": "Stop Media on Power Off",
    "editor.volume_section_title": "Volume Controls",
    "editor.show_volume": "Show Volume Controls",
    "editor.volume_entity": "Volume Entity (External AVR/Soundbar, Optional)",
    "editor.volume_entity_helper": "Optional. If not set, the default selected Media Player will be used.",
    "editor.show_volume_step_buttons": "Show Step Buttons (− / +)",
    "editor.volume_step": "Volume Step %",
    "card.latest_movie_badge": "LATEST MOVIE",
    "card.latest_episode_badge": "LATEST EPISODE",
    "card.latest_series_badge": "LATEST SERIES",
    "idle.spotlight": "LIBRARY SPOTLIGHT",
    "idle.discover": "DISCOVER",
    "search.placeholder_title": "Search Title",
    "search.placeholder_genre": "Genre",
    "search.all_genres": "All Genres"
  },
  de: {
    loading: "Laden…",
    no_media: "Keine Medien gefunden",
    error: "Fehler beim Laden",
    new: "Neu",
    minutes: "Min",
    play: "Abspielen",
    pause: "Pause",
    stop: "Stopp",
    previous: "Zurück",
    next: "Weiter",
    nothing_playing: "Nichts wird abgespielt",
    entity_not_found: "Entität nicht gefunden",
    rewinding: "SPULEN",
    no_trailer: "Kein Trailer verfügbar",
    // Editor
    "editor.entity": "Entität",
    "editor.title": "Titel",
    "editor.show_title": "Titel anzeigen",
    "editor.show_subtitle": "Interpret / Serie anzeigen",
    "editor.show_year": "Jahr anzeigen",
    "editor.show_runtime": "Laufzeit anzeigen",
    "editor.show_rating": "Bewertung anzeigen",
    "editor.show_genres": "Genre anzeigen",
    "editor.show_client": "Jellyfin-Client anzeigen",
    "editor.show_device_name": "Gerätename anzeigen",
    "editor.show_user": "Benutzer anzeigen",
    "editor.show_time": "Verstrichene / Restzeit anzeigen",
    "editor.show_background": "Hintergrund anzeigen",
    "editor.use_series_image": "Serien-Cover verwenden",
    "editor.show_media_type_badge": "Medientyp-Abzeichen anzeigen",
    "editor.badge_style": "Abzeichen-Stil",
    "editor.badge_style_poster": "Abzeichen auf Poster (Standard)",
    "editor.badge_style_header": "Abzeichen in Kopfzeile",
    "editor.badge_style_inline": "In Metadaten eingebettet",
    "editor.badge_style_none": "Ausgeblendet",
    "editor.show_watched_status": "Gesehen-Status anzeigen",
    "editor.show_date_added": "Hinzugefügt am anzeigen",
    "editor.show_description": "Beschreibung anzeigen",
    "editor.layout": "Layout",
    "editor.layout_carousel": "Karussell",
    "editor.layout_grid": "Raster",
    "editor.layout_list": "Liste",
    "editor.layout_featured": "Hervorgehoben",
    "editor.featured_columns_helper": "Anzahl der Spalten für Seitenkarten neben dem Hauptposter (1 bis 4)",
    "editor.featured_rows": "Zeilen",
    "editor.featured_rows_helper": "Anzahl der Zeilen für Seitenkarten neben dem Hauptposter (2 oder 3)",
    "editor.featured_queue_backdrop": "Karten-Hintergrundbild anzeigen",
    "editor.featured_queue_backdrop_helper": "Fanart-Hintergrundbild in den Karten anzeigen",
    "editor.show_card_backdrop": "Karten-Hintergrundbild anzeigen",
    "editor.show_card_backdrop_helper": "Fanart-Hintergrundbild in den Karten anzeigen",
    "editor.media_type": "Medientyp",
    "editor.media_type_both": "Filme & Serien",
    "editor.media_type_movies_episodes": "Filme & Episoden",
    "editor.media_type_movies": "Nur Filme",
    "editor.media_type_series": "Nur Serien",
    "editor.media_type_episodes": "Nur Episoden",
    "editor.media_type_next_up": "Als Nächstes",
    "editor.tv_content": "TV-Inhalt",
    "editor.tv_content_series": "Shows / Serien",
    "editor.tv_content_episodes": "Episoden",
    "editor.items_per_page": "Elemente pro Seite",
    "editor.max_pages": "Max. Seiten (0 = kein Limit)",
    "editor.auto_swipe": "Auto-Swipe (Sek., 0 = aus)",
    "editor.new_badge_days": 'Badge "Neu" Tage (0 = aus)',
    "editor.click_action": "Kurz drücken (Klick)",
    "editor.hold_action": "Lang drücken (Halten)",
    "editor.double_tap_action": "Doppeltippen",
    "editor.action_jellyfin": "In Jellyfin öffnen",
    "editor.action_play_browser": "Im Browser abspielen",
    "editor.action_play_client": "Auf Jellyfin-Client abspielen",
    "editor.action_cast": "An Chromecast senden",
    "editor.action_more_info": "Mehr Informationen",
    "editor.action_trailer": "Trailer ansehen",
    "editor.action_none": "Keine Aktion",
    "editor.action_call_service": "Skript ausführen",
    "editor.service_to_call": "Skript",
    "editor.service_data": 'Servicedaten (Optional JSON, z.B. {"player":"tv"})',
    "editor.default_cast_device": "Standard-Chromecast-Gerät",
    "editor.default_client_device": "Standard-Jellyfin-Client",
    "editor.no_client_devices_warning": "Keine Jellyfin-Client-Geräte in der JellyHA-Integration konfiguriert. Bitte konfigurieren Sie Geräte unter Einstellungen → Geräte & Dienste → JellyHA → Konfigurieren.",
    "editor.enable_browser_player": '"Im Browser abspielen" aktivieren',
    "editor.show_now_playing_overlay": '"Jetzt läuft"-Overlay anzeigen',
    "editor.enable_custom_play_actions": "Benutzerdefinierte Wiedergabeaktionen",
    "editor.custom_play_actions_helper": "Wenn aktiviert, werden Wiedergabeziele im Dialogfeld durch modal_play_actions in YAML gesteuert. Sie können Browser-Wiedergabe (type: browser), Cast-Geräte (type: cast), mehrere Skripte (type: script) oder Beschriftungen hinzufügen. Wenn deaktiviert, gelten die Standardeinstellungen.",
    "editor.custom_play_actions_none_configured": "Es wurden noch keine Aktionen ausgewählt. Aktivieren Sie Browser-Wiedergabe, konfigurieren Sie oben ein Cast-Gerät oder Skript oder definieren Sie Ziele in YAML unter modal_play_actions.",
    "modal.play_on": "Abspielen auf",
    "modal.play_on_client": "Auf Client abspielen",
    "modal.play_in_browser": "Im Browser abspielen",
    "modal.cancel": "Abbrechen",
    "editor.metadata_position": "Metadaten-Position",
    "editor.metadata_below": "Darunter",
    "editor.metadata_above": "Darüber",
    "editor.sort_order": "Sortierung",
    "editor.sort_date_added_desc": "Hinzugefügt (Neueste zuerst)",
    "editor.sort_date_added_asc": "Hinzugefügt (Älteste zuerst)",
    "editor.sort_title_asc": "Titel (A-Z)",
    "editor.sort_title_desc": "Titel (Z-A)",
    "editor.sort_year_desc": "Jahr (Neueste zuerst)",
    "editor.sort_year_asc": "Jahr (Älteste zuerst)",
    "editor.sort_last_played_desc": "Zuletzt gespielt (Neueste zuerst)",
    "editor.sort_last_played_asc": "Zuletzt gespielt (Älteste zuerst)",
    "editor.enable_pagination": "Seitennummerierung aktivieren",
    "editor.show_pagination_dots": "Paginierungspunkte anzeigen",
    "editor.filter_watch_status": "Gesehen-Status filtern",
    "editor.filter_all": "Alle",
    "editor.filter_unwatched": "Ungesehen",
    "editor.filter_watched": "Gesehen",
    "editor.filter_favorites": "Favoriten filtern",
    "editor.filter_new_items": "Neue Elemente filtern",
    "editor.columns": "Spalten",
    "editor.rows": "Zeilen",
    "editor.media_player": "Medienplayer",
    "editor.now_playing_sensor": "Medienplayer",
    "editor.auto": "Automatisch",
    "editor.show_search": "Suchleiste anzeigen",
    "editor.show_controls": "Wiedergabesteuerung anzeigen",
    "editor.horizontal_alignment": "Karussell-Ausrichtung",
    "editor.alignment_center": "Zentriert",
    "editor.alignment_left": "Links",
    "editor.subtitles": "Cast-Untertitel",
    "editor.subtitles_auto": "Automatisch (Jellyfin-Benutzerprofil)",
    "editor.subtitles_none": "Keine (Deaktiviert)",
    "editor.subtitles_forced_only": "Nur erzwungene",
    "editor.subtitles_custom": "Benutzerdefinierte Sprachliste",
    "editor.subtitle_languages": "Cast-Untertitelpriorität (z. B. sl, en)",
    "editor.idle_section_title": "Ambient-Anzeige (im Ruhezustand)",
    "editor.idle_backdrop_cycle": "Mediathek im Ruhezustand durchwechseln",
    "editor.idle_cycle_interval": "Wechselintervall (Sekunden)",
    "editor.idle_display_mode": "Anzeigestil",
    "editor.idle_display_mode_backdrop": "Vollbild-Fanart (Bildschirmschoner)",
    "editor.idle_display_mode_card": "Karten-Layout (Poster + Hintergrund)",
    "editor.playing_display_mode": "Wiedergabe-Anzeigestil",
    "editor.playing_display_mode_card": "Karten-Layout (Poster + Details)",
    "editor.playing_display_mode_full_art": "Vollbild-Grafik (Kino-Held)",
    "editor.playing_artwork_source": "Wiedergabe-Grafikbild",
    "editor.playing_artwork_source_backdrop": "Fanart-Hintergrund",
    "editor.playing_artwork_source_poster": "Poster",
    "editor.playing_artwork_fit": "Grafik-Anpassung",
    "editor.playing_artwork_fit_cover": "Ausfüllen (Karte füllen)",
    "editor.playing_artwork_fit_contain": "Einpassen (Ganzes Bild)",
    "editor.idle_media_type": "Medientypen für Anzeige",
    "editor.idle_content_source": "Präsentierte Inhalte",
    "editor.idle_source_random": "Zufällige Mediathek-Titel",
    "editor.idle_source_recent": "Kürzlich hinzugefügt",
    "editor.idle_source_latest_movie": "Neuester Film",
    "editor.idle_source_latest_episode": "Neueste Serienfolge",
    "editor.idle_source_latest_both": "Neuester Film & Folge abwechselnd",
    "editor.idle_recent_limit": "Anzahl der kürzlich hinzugefügten Titel",
    "card.latest_movie_badge": "NEUER FILM",
    "card.latest_episode_badge": "NEUE FOLGE",
    "card.latest_series_badge": "NEUE SERIE",
    "idle.spotlight": "HIGHLIGHT",
    "idle.discover": "ENTDECKEN",
    "search.placeholder_title": "Titel suchen",
    "search.placeholder_genre": "Genre",
    "search.all_genres": "Alle Genres"
  },
  fr: {
    loading: "Chargement…",
    no_media: "Aucun média récent trouvé",
    error: "Erreur de chargement des médias",
    new: "Nouveau",
    minutes: "min",
    play: "Lire",
    pause: "Pause",
    stop: "Arrêt",
    previous: "Précédent",
    next: "Suivant",
    nothing_playing: "Rien en lecture",
    entity_not_found: "Entité non trouvée",
    rewinding: "BOBINAGE",
    no_trailer: "Aucune bande-annonce disponible",
    // Editor
    "editor.entity": "Entité",
    "editor.title": "Titre",
    "editor.show_title": "Afficher le titre",
    "editor.show_subtitle": "Afficher l'artiste / la série",
    "editor.show_year": "Afficher l'année",
    "editor.show_runtime": "Afficher la durée",
    "editor.show_rating": "Afficher la note",
    "editor.show_genres": "Afficher le genre",
    "editor.show_client": "Afficher le client Jellyfin",
    "editor.show_device_name": "Afficher le nom de l'appareil",
    "editor.show_user": "Afficher l'utilisateur",
    "editor.show_time": "Afficher le temps écoulé / restant",
    "editor.show_background": "Afficher l'arrière-plan",
    "editor.use_series_image": "Utiliser l'image de couverture de la série",
    "editor.show_media_type_badge": "Afficher le badge de type de média",
    "editor.badge_style": "Style de badge",
    "editor.badge_style_poster": "Badge sur l’affiche (Par défaut)",
    "editor.badge_style_header": "Badge dans l’en-tête",
    "editor.badge_style_inline": "Intégré aux métadonnées",
    "editor.badge_style_none": "Masqué",
    "editor.show_watched_status": "Afficher le statut de visionnage",
    "editor.show_date_added": "Afficher la date d'ajout",
    "editor.show_description": "Afficher la description",
    "editor.layout": "Mise en page",
    "editor.layout_carousel": "Carrousel",
    "editor.layout_grid": "Grille",
    "editor.layout_list": "Liste",
    "editor.layout_featured": "En vedette",
    "editor.featured_columns_helper": "Nombre de colonnes de cartes latérales à côté de l'affiche principale (1 à 4)",
    "editor.featured_rows": "Lignes",
    "editor.featured_rows_helper": "Nombre de lignes de cartes latérales à côté de l'affiche principale (2 ou 3)",
    "editor.featured_queue_backdrop": "Afficher l'arrière-plan des cartes",
    "editor.featured_queue_backdrop_helper": "Afficher l'arrière-plan fanart dans les cartes",
    "editor.show_card_backdrop": "Afficher l'arrière-plan des cartes",
    "editor.show_card_backdrop_helper": "Afficher l'arrière-plan fanart dans les cartes",
    "editor.media_type": "Type de média",
    "editor.media_type_both": "Films et séries",
    "editor.media_type_movies_episodes": "Films et épisodes",
    "editor.media_type_movies": "Films seulement",
    "editor.media_type_series": "Séries seulement",
    "editor.media_type_episodes": "Épisodes uniquement",
    "editor.media_type_next_up": "À suivre",
    "editor.tv_content": "Contenu TV",
    "editor.tv_content_series": "Émissions / Séries",
    "editor.tv_content_episodes": "Épisodes",
    "editor.items_per_page": "Éléments par page",
    "editor.max_pages": "Pages max (0 = illimité)",
    "editor.auto_swipe": "Défilement auto (sec, 0 = désactivé)",
    "editor.new_badge_days": "Jours badge nouveau (0 = désactivé)",
    "editor.click_action": "Appui court (Clic)",
    "editor.hold_action": "Appui long (Maintenir)",
    "editor.double_tap_action": "Double appui",
    "editor.action_jellyfin": "Ouvrir dans Jellyfin",
    "editor.action_play_browser": "Lire dans le navigateur",
    "editor.action_play_client": "Lire sur le client Jellyfin",
    "editor.action_cast": "Caster sur Chromecast",
    "editor.action_more_info": "Plus d'informations",
    "editor.action_trailer": "Voir la bande-annonce",
    "editor.action_none": "Aucune action",
    "editor.action_call_service": "Exécuter un script",
    "editor.service_to_call": "Script",
    "editor.service_data": 'Données du service (JSON optionnel, ex: {"player":"tv"})',
    "editor.default_cast_device": "Appareil Cast par défaut",
    "editor.default_client_device": "Client Jellyfin par défaut",
    "editor.no_client_devices_warning": "Aucun appareil client Jellyfin configuré dans l'intégration JellyHA. Veuillez configurer les appareils dans Paramètres → Appareils et services → JellyHA → Configurer.",
    "editor.enable_browser_player": 'Activer "Lire dans le navigateur"',
    "editor.show_now_playing_overlay": 'Superposition "En lecture"',
    "editor.enable_custom_play_actions": "Actions de lecture personnalisées",
    "editor.custom_play_actions_helper": "Lorsque cette option est activée, les cibles de lecture sont contrôlées par modal_play_actions en YAML. Vous pouvez configurer la lecture dans le navigateur (type: browser), des appareils Cast (type: cast), plusieurs scripts (type: script) ou des libellés personnalisés. Lorsque désactivée, les paramètres par défaut de la carte sont utilisés.",
    "editor.custom_play_actions_none_configured": "Aucune action n'a encore été sélectionnée. Activez la lecture dans le navigateur, configurez un appareil Cast ou un script ci-dessus, ou définissez des cibles en YAML sous modal_play_actions.",
    "modal.play_on": "Lire sur",
    "modal.play_on_client": "Lire sur le client",
    "modal.play_in_browser": "Lire dans le navigateur",
    "modal.cancel": "Annuler",
    "editor.metadata_position": "Position des métadonnées",
    "editor.metadata_below": "Dessous",
    "editor.metadata_above": "Dessus",
    "editor.sort_order": "Ordre de tri",
    "editor.sort_date_added_desc": "Date d'ajout (Plus récent)",
    "editor.sort_date_added_asc": "Date d'ajout (Plus ancien)",
    "editor.sort_title_asc": "Titre (A-Z)",
    "editor.sort_title_desc": "Titre (Z-A)",
    "editor.sort_year_desc": "Année (Plus récent)",
    "editor.sort_year_asc": "Année (Plus ancien)",
    "editor.sort_last_played_desc": "Dernière lecture (Plus récent)",
    "editor.sort_last_played_asc": "Dernière lecture (Plus ancien)",
    "editor.enable_pagination": "Activer la pagination",
    "editor.show_pagination_dots": "Afficher les points de pagination",
    "editor.filter_watch_status": "Filtrer le statut de visionnage",
    "editor.filter_all": "Tous",
    "editor.filter_unwatched": "Non vus",
    "editor.filter_watched": "Vus",
    "editor.filter_favorites": "Filtrer les favoris",
    "editor.filter_new_items": "Filtrer les nouveaux éléments",
    "editor.columns": "Colonnes",
    "editor.rows": "Lignes",
    "editor.media_player": "Lecteur multimédia",
    "editor.now_playing_sensor": "Lecteur multimédia",
    "editor.auto": "Auto",
    "editor.show_search": "Afficher la barre de recherche",
    "editor.show_controls": "Afficher les commandes de lecture",
    "editor.horizontal_alignment": "Alignement du carrousel",
    "editor.alignment_center": "Centré",
    "editor.alignment_left": "Gauche",
    "editor.subtitles": "Sous-titres Cast",
    "editor.subtitles_auto": "Auto (Profil utilisateur Jellyfin)",
    "editor.subtitles_none": "Aucun (Désactivé)",
    "editor.subtitles_forced_only": "Forcés uniquement",
    "editor.subtitles_custom": "Liste de langues personnalisée",
    "editor.subtitle_languages": "Priorité des sous-titres Cast (ex. sl, en)",
    "editor.idle_section_title": "Vitrine d’ambiance (en veille)",
    "editor.idle_backdrop_cycle": "Faire défiler les médias en veille",
    "editor.idle_cycle_interval": "Intervalle de défilement (secondes)",
    "editor.idle_display_mode": "Style d’affichage",
    "editor.idle_display_mode_backdrop": "Arrière-plan complet (Économiseur)",
    "editor.idle_display_mode_card": "Disposition carte (Affiche + Fond)",
    "editor.playing_display_mode": "Style d’affichage en lecture",
    "editor.playing_display_mode_card": "Disposition carte (Affiche + Détails)",
    "editor.playing_display_mode_full_art": "Plein écran artistique (Héros cinématographique)",
    "editor.playing_artwork_source": "Image artistique de lecture",
    "editor.playing_artwork_source_backdrop": "Arrière-plan Fanart",
    "editor.playing_artwork_source_poster": "Affiche",
    "editor.playing_artwork_fit": "Ajustement de l’image",
    "editor.playing_artwork_fit_cover": "Couvrir (Remplir la carte)",
    "editor.playing_artwork_fit_contain": "Contenir (Image entière)",
    "editor.idle_media_type": "Types de médias à afficher",
    "editor.idle_content_source": "Contenu à afficher",
    "editor.idle_source_random": "Médias aléatoires",
    "editor.idle_source_recent": "Récemment ajoutés",
    "editor.idle_source_latest_movie": "Dernier film ajouté",
    "editor.idle_source_latest_episode": "Dernier épisode ajouté",
    "editor.idle_source_latest_both": "Alterner dernier film et épisode",
    "editor.idle_recent_limit": "Nombre d'éléments récents",
    "card.latest_movie_badge": "DERNIER FILM",
    "card.latest_episode_badge": "DERNIER ÉPISODE",
    "card.latest_series_badge": "DERNIÈRE SÉRIE",
    "idle.spotlight": "EN VEDETTE",
    "idle.discover": "DÉCOUVRIR",
    "search.placeholder_title": "Rechercher un titre",
    "search.placeholder_genre": "Genre",
    "search.all_genres": "Tous les genres"
  },
  es: {
    loading: "Cargando…",
    no_media: "No se encontraron medios recientes",
    error: "Error al cargar medios",
    new: "Nuevo",
    minutes: "min",
    play: "Reproducir",
    pause: "Pausa",
    stop: "Detener",
    previous: "Anterior",
    next: "Siguiente",
    nothing_playing: "Nada sonando",
    entity_not_found: "Entidad no encontrada",
    rewinding: "REBOBINANDO",
    no_trailer: "No hay tráiler disponible",
    // Editor
    "editor.entity": "Entidad",
    "editor.title": "Título",
    "editor.show_title": "Mostrar título",
    "editor.show_subtitle": "Mostrar artista / serie",
    "editor.show_year": "Mostrar año",
    "editor.show_runtime": "Mostrar duración",
    "editor.show_rating": "Mostrar clasificación",
    "editor.show_genres": "Mostrar género",
    "editor.show_client": "Mostrar cliente Jellyfin",
    "editor.show_device_name": "Mostrar nombre del dispositivo",
    "editor.show_user": "Mostrar usuario",
    "editor.show_time": "Mostrar tiempo transcurrido / restante",
    "editor.show_background": "Mostrar fondo",
    "editor.use_series_image": "Usar imagen de portada de serie",
    "editor.show_media_type_badge": "Mostrar insignia de tipo de medio",
    "editor.badge_style": "Estilo de insignia",
    "editor.badge_style_poster": "Insignia en póster (Por defecto)",
    "editor.badge_style_header": "Insignia en encabezado",
    "editor.badge_style_inline": "En los metadatos",
    "editor.badge_style_none": "Oculto",
    "editor.show_watched_status": "Mostrar estado de visualización",
    "editor.show_date_added": "Mostrar fecha de adición",
    "editor.show_description": "Mostrar descripción",
    "editor.layout": "Diseño",
    "editor.layout_carousel": "Carrusel",
    "editor.layout_grid": "Cuadrícula",
    "editor.layout_list": "Lista",
    "editor.layout_featured": "Destacado",
    "editor.featured_columns_helper": "Número de columnas de tarjetas laterales junto al póster principal (1 a 4)",
    "editor.featured_rows": "Filas",
    "editor.featured_rows_helper": "Número de filas de tarjetas laterales junto al póster principal (2 o 3)",
    "editor.featured_queue_backdrop": "Mostrar fondo de tarjetas",
    "editor.featured_queue_backdrop_helper": "Mostrar imagen de fondo fanart en las tarjetas",
    "editor.show_card_backdrop": "Mostrar fondo de tarjetas",
    "editor.show_card_backdrop_helper": "Mostrar imagen de fondo fanart en las tarjetas",
    "editor.media_type": "Tipo de medio",
    "editor.media_type_both": "Películas y Series",
    "editor.media_type_movies_episodes": "Películas y episodios",
    "editor.media_type_movies": "Solo películas",
    "editor.media_type_series": "Solo series",
    "editor.media_type_episodes": "Solo episodios",
    "editor.media_type_next_up": "A continuación",
    "editor.tv_content": "Contenido de TV",
    "editor.tv_content_series": "Programas / Series",
    "editor.tv_content_episodes": "Episodios",
    "editor.items_per_page": "Elementos por página",
    "editor.max_pages": "Máx. páginas (0 = sin límite)",
    "editor.auto_swipe": "Deslizamiento automático (seg, 0 = apagado)",
    "editor.new_badge_days": "Días de insignia nueva (0 = apagado)",
    "editor.click_action": "Pulsación corta (Clic)",
    "editor.hold_action": "Pulsación larga (Mantener)",
    "editor.double_tap_action": "Doble toque",
    "editor.action_jellyfin": "Abrir en Jellyfin",
    "editor.action_play_browser": "Reproducir en el navegador",
    "editor.action_play_client": "Reproducir en cliente Jellyfin",
    "editor.action_cast": "Cast a Chromecast",
    "editor.action_more_info": "Más información",
    "editor.action_trailer": "Ver tráiler",
    "editor.action_none": "Ninguna acción",
    "editor.action_call_service": "Ejecutar script",
    "editor.service_to_call": "Script",
    "editor.service_data": 'Datos del servicio (JSON opcional, ej. {"player":"tv"})',
    "editor.default_cast_device": "Dispositivo Cast predeterminado",
    "editor.default_client_device": "Cliente Jellyfin predeterminado",
    "editor.no_client_devices_warning": "No hay dispositivos cliente Jellyfin configurados en la integración de JellyHA. Configure dispositivos en Configuración → Dispositivos y servicios → JellyHA → Configurar.",
    "editor.enable_browser_player": 'Habilitar "Reproducir en el navegador"',
    "editor.show_now_playing_overlay": 'Superposición "Reproduciendo"',
    "editor.enable_custom_play_actions": "Acciones de reproducción personalizadas",
    "editor.custom_play_actions_helper": "Cuando está habilitado, los destinos de reproducción se controlan mediante modal_play_actions en YAML. Puede configurar reproducción en navegador (type: browser), dispositivos Cast (type: cast), múltiples scripts (type: script) o etiquetas personalizadas. Cuando está deshabilitado, se utiliza la configuración estándar.",
    "editor.custom_play_actions_none_configured": "Aún no se ha seleccionado ninguna acción. Habilite la reproducción en navegador, configure un dispositivo Cast o un script arriba, o defina destinos en YAML bajo modal_play_actions.",
    "modal.play_on": "Reproducir en",
    "modal.play_on_client": "Reproducir en cliente",
    "modal.play_in_browser": "Reproducir en el navegador",
    "modal.cancel": "Cancelar",
    "editor.metadata_position": "Posición de metadatos",
    "editor.metadata_below": "Debajo",
    "editor.metadata_above": "Arriba",
    "editor.sort_order": "Orden de clasificación",
    "editor.sort_date_added_desc": "Fecha de adición (Más reciente)",
    "editor.sort_date_added_asc": "Fecha de adición (Más antiguo)",
    "editor.sort_title_asc": "Título (A-Z)",
    "editor.sort_title_desc": "Título (Z-A)",
    "editor.sort_year_desc": "Año (Más reciente)",
    "editor.sort_year_asc": "Año (Más antiguo)",
    "editor.sort_last_played_desc": "Última reproducción (Más reciente)",
    "editor.sort_last_played_asc": "Última reproducción (Más antiguo)",
    "editor.enable_pagination": "Habilitar paginación",
    "editor.show_pagination_dots": "Mostrar puntos de paginación",
    "editor.filter_watch_status": "Filtrar estado de visualización",
    "editor.filter_all": "Todos",
    "editor.filter_unwatched": "No vistos",
    "editor.filter_watched": "Vistos",
    "editor.filter_favorites": "Filtrar favoritos",
    "editor.filter_new_items": "Filtrar elementos nuevos",
    "editor.columns": "Columnas",
    "editor.rows": "Filas",
    "editor.media_player": "Reproductor multimedia",
    "editor.now_playing_sensor": "Reproductor multimedia",
    "editor.auto": "Auto",
    "editor.show_search": "Mostrar barra de búsqueda",
    "editor.show_controls": "Mostrar controles de reproducción",
    "editor.horizontal_alignment": "Alineación del carrusel",
    "editor.alignment_center": "Centrado",
    "editor.alignment_left": "Izquierda",
    "editor.subtitles": "Subtítulos Cast",
    "editor.subtitles_auto": "Automático (Perfil de usuario de Jellyfin)",
    "editor.subtitles_none": "Ninguno (Desactivado)",
    "editor.subtitles_forced_only": "Solo forzados",
    "editor.subtitles_custom": "Lista de idiomas personalizada",
    "editor.subtitle_languages": "Prioridad de subtítulos Cast (p. ej. sl, en)",
    "editor.idle_section_title": "Muestra ambiental (en reposo)",
    "editor.idle_backdrop_cycle": "Rotar medios de biblioteca en reposo",
    "editor.idle_cycle_interval": "Intervalo de rotación (segundos)",
    "editor.idle_display_mode": "Estilo de visualización",
    "editor.idle_display_mode_backdrop": "Fondo completo (Salvapantallas)",
    "editor.idle_display_mode_card": "Diseño tarjeta (Póster + Fondo)",
    "editor.playing_display_mode": "Estilo de visualización de reproducción",
    "editor.playing_display_mode_card": "Diseño tarjeta (Póster + Detalles)",
    "editor.playing_display_mode_full_art": "Ilustración completa (Héroe cinematográfico)",
    "editor.playing_artwork_source": "Imagen de la ilustración",
    "editor.playing_artwork_source_backdrop": "Fondo Fanart",
    "editor.playing_artwork_source_poster": "Póster",
    "editor.playing_artwork_fit": "Ajuste de la imagen",
    "editor.playing_artwork_fit_cover": "Cubrir (Llenar tarjeta)",
    "editor.playing_artwork_fit_contain": "Contener (Imagen completa)",
    "editor.idle_media_type": "Tipos de medios a mostrar",
    "editor.idle_content_source": "Contenido a mostrar",
    "editor.idle_source_random": "Medios aleatorios",
    "editor.idle_source_recent": "Añadidos recientemente",
    "editor.idle_source_latest_movie": "Última película añadida",
    "editor.idle_source_latest_episode": "Último episodio añadido",
    "editor.idle_source_latest_both": "Alternar última película y episodio",
    "editor.idle_recent_limit": "Número de elementos recientes",
    "card.latest_movie_badge": "ÚLTIMA PELÍCULA",
    "card.latest_episode_badge": "ÚLTIMO EPISODIO",
    "card.latest_series_badge": "ÚLTIMA SERIE",
    "idle.spotlight": "DESTACADO",
    "idle.discover": "DESCUBRIR",
    "search.placeholder_title": "Buscar título",
    "search.placeholder_genre": "Género",
    "search.all_genres": "Todos los géneros"
  },
  it: {
    loading: "Caricamento…",
    no_media: "Nessun media recente trovato",
    error: "Errore nel caricamento dei media",
    new: "Nuovo",
    minutes: "min",
    play: "Riproduci",
    pause: "Pausa",
    stop: "Stop",
    previous: "Precedente",
    next: "Successivo",
    nothing_playing: "Niente in riproduzione",
    entity_not_found: "Entità non trovata",
    rewinding: "RIAVVOLGIMENTO",
    no_trailer: "Nessun trailer disponibile",
    // Editor
    "editor.entity": "Entità",
    "editor.title": "Titolo",
    "editor.show_title": "Mostra titolo",
    "editor.show_subtitle": "Mostra artista / serie",
    "editor.show_year": "Mostra anno",
    "editor.show_runtime": "Mostra durata",
    "editor.show_rating": "Mostra valutazione",
    "editor.show_genres": "Mostra genere",
    "editor.show_client": "Mostra client Jellyfin",
    "editor.show_device_name": "Mostra nome del dispositivo",
    "editor.show_user": "Mostra utente",
    "editor.show_time": "Mostra tempo trascorso / rimanente",
    "editor.show_background": "Mostra sfondo",
    "editor.use_series_image": "Usa immagine copertina serie",
    "editor.show_media_type_badge": "Mostra badge tipo media",
    "editor.badge_style": "Stile badge",
    "editor.badge_style_poster": "Badge sulla locandina (Predefinito)",
    "editor.badge_style_header": "Badge nell’intestazione",
    "editor.badge_style_inline": "Nei metadati",
    "editor.badge_style_none": "Nascosto",
    "editor.show_watched_status": "Mostra stato guardato",
    "editor.show_date_added": "Mostra data aggiunta",
    "editor.show_description": "Mostra descrizione",
    "editor.layout": "Layout",
    "editor.layout_carousel": "Carosello",
    "editor.layout_grid": "Griglia",
    "editor.layout_list": "Elenco",
    "editor.layout_featured": "In evidenza",
    "editor.featured_columns_helper": "Numero di colonne di schede laterali accanto al poster principale (da 1 a 4)",
    "editor.featured_rows": "Righe",
    "editor.featured_rows_helper": "Numero di righe di schede laterali accanto al poster principale (2 o 3)",
    "editor.featured_queue_backdrop": "Mostra sfondo schede",
    "editor.featured_queue_backdrop_helper": "Mostra lo sfondo fanart nelle schede",
    "editor.show_card_backdrop": "Mostra sfondo schede",
    "editor.show_card_backdrop_helper": "Mostra lo sfondo fanart nelle schede",
    "editor.media_type": "Tipo di media",
    "editor.media_type_both": "Film e Serie TV",
    "editor.media_type_movies_episodes": "Film ed episodi",
    "editor.media_type_movies": "Solo Film",
    "editor.media_type_series": "Solo Serie TV",
    "editor.media_type_episodes": "Solo episodi",
    "editor.media_type_next_up": "In coda",
    "editor.tv_content": "Contenuto TV",
    "editor.tv_content_series": "Programmi / Serie TV",
    "editor.tv_content_episodes": "Episodi",
    "editor.items_per_page": "Elementi per pagina",
    "editor.max_pages": "Max pagine (0 = nessun limite)",
    "editor.auto_swipe": "Scorrimento automatico (sec, 0 = spento)",
    "editor.new_badge_days": "Giorni badge nuovo (0 = spento)",
    "editor.click_action": "Pressione breve (Click)",
    "editor.hold_action": "Pressione lunga (Tieni premuto)",
    "editor.double_tap_action": "Doppio tocco",
    "editor.action_jellyfin": "Apri in Jellyfin",
    "editor.action_play_browser": "Riproduci nel browser",
    "editor.action_play_client": "Riproduci su client Jellyfin",
    "editor.action_cast": "Cast su Chromecast",
    "editor.action_more_info": "Più informazioni",
    "editor.action_trailer": "Guarda il trailer",
    "editor.action_none": "Nessuna azione",
    "editor.action_call_service": "Esegui script",
    "editor.service_to_call": "Script",
    "editor.service_data": 'Dati del servizio (JSON opzionale, es. {"player":"tv"})',
    "editor.default_cast_device": "Dispositivo Cast predefinito",
    "editor.default_client_device": "Client Jellyfin predefinito",
    "editor.no_client_devices_warning": "Nessun dispositivo client Jellyfin configurato nell'integrazione JellyHA. Configurare i dispositivi in Impostazioni → Dispositivi e servizi → JellyHA → Configura.",
    "editor.enable_browser_player": 'Abilita "Riproduci nel browser"',
    "editor.show_now_playing_overlay": 'Overlay "In riproduzione"',
    "editor.enable_custom_play_actions": "Azioni di riproduzione personalizzate",
    "editor.custom_play_actions_helper": "Se abilitato, le destinazioni di riproduzione sono controllate da modal_play_actions in YAML. È possibile configurare riproduzione nel browser (type: browser), dispositivi Cast (type: cast), più script (type: script) o etichette personalizzate. Quando disabilitato, vengono usate le impostazioni standard.",
    "editor.custom_play_actions_none_configured": "Nessuna azione è stata ancora selezionata. Abilita la riproduzione nel browser, configura un dispositivo Cast o uno script sopra, o definisci destinazioni in YAML sotto modal_play_actions.",
    "modal.play_on": "Riproduci su",
    "modal.play_on_client": "Riproduci su client",
    "modal.play_in_browser": "Riproduci nel browser",
    "modal.cancel": "Annulla",
    "editor.metadata_position": "Posizione metadati",
    "editor.metadata_below": "Sotto",
    "editor.metadata_above": "Sopra",
    "editor.sort_order": "Ordinamento",
    "editor.sort_date_added_desc": "Data aggiunta (Più recente)",
    "editor.sort_date_added_asc": "Data aggiunta (Meno recente)",
    "editor.sort_title_asc": "Titolo (A-Z)",
    "editor.sort_title_desc": "Titolo (Z-A)",
    "editor.sort_year_desc": "Anno (Più recente)",
    "editor.sort_year_asc": "Anno (Meno recente)",
    "editor.sort_last_played_desc": "Ultima riproduzione (Più recente)",
    "editor.sort_last_played_asc": "Ultima riproduzione (Meno recente)",
    "editor.enable_pagination": "Abilita impaginazione",
    "editor.show_pagination_dots": "Mostra punti impaginazione",
    "editor.filter_watch_status": "Filtra stato guardato",
    "editor.filter_all": "Tutti",
    "editor.filter_unwatched": "Non guardati",
    "editor.filter_watched": "Guardati",
    "editor.filter_favorites": "Filtra preferiti",
    "editor.filter_new_items": "Filtra nuovi elementi",
    "editor.columns": "Colonne",
    "editor.rows": "Righe",
    "editor.media_player": "Lettore multimediale",
    "editor.now_playing_sensor": "Lettore multimediale",
    "editor.auto": "Auto",
    "editor.show_search": "Mostra barra di ricerca",
    "editor.show_controls": "Mostra controlli di riproduzione",
    "editor.horizontal_alignment": "Allineamento carosello",
    "editor.alignment_center": "Centro",
    "editor.alignment_left": "Sinistra",
    "editor.subtitles": "Sottotitoli Cast",
    "editor.subtitles_auto": "Automatico (Profilo utente Jellyfin)",
    "editor.subtitles_none": "Nessuno (Disabilitato)",
    "editor.subtitles_forced_only": "Solo forzati",
    "editor.subtitles_custom": "Elenco lingue personalizzato",
    "editor.subtitle_languages": "Priorità sottotitoli Cast (es. sl, en)",
    "editor.idle_section_title": "Vetrina ambientale (inattivo)",
    "editor.idle_backdrop_cycle": "Scorri elementi libreria in inattività",
    "editor.idle_cycle_interval": "Intervallo di rotazione (secondi)",
    "editor.idle_display_mode": "Stile visualizzazione",
    "editor.idle_display_mode_backdrop": "Sfondo completo (Salvaschermo)",
    "editor.idle_display_mode_card": "Layout scheda (Locandina + Sfondo)",
    "editor.playing_display_mode": "Stile visualizzazione riproduzione",
    "editor.playing_display_mode_card": "Layout scheda (Locandina + Dettagli)",
    "editor.playing_display_mode_full_art": "Opera d’arte completa (Eroe cinematografico)",
    "editor.playing_artwork_source": "Immagine opera d’arte",
    "editor.playing_artwork_source_backdrop": "Sfondo Fanart",
    "editor.playing_artwork_source_poster": "Locandina",
    "editor.playing_artwork_fit": "Adattamento immagine",
    "editor.playing_artwork_fit_cover": "Copri (Riempi scheda)",
    "editor.playing_artwork_fit_contain": "Contieni (Immagine intera)",
    "editor.idle_media_type": "Tipi di media da mostrare",
    "editor.idle_content_source": "Contenuto da mostrare",
    "editor.idle_source_random": "Elementi casuali",
    "editor.idle_source_recent": "Aggiunti di recente",
    "editor.idle_source_latest_movie": "Ultimo film aggiunto",
    "editor.idle_source_latest_episode": "Ultimo episodio aggiunto",
    "editor.idle_source_latest_both": "Alterna ultimo film ed episodio",
    "editor.idle_recent_limit": "Numero di elementi recenti",
    "card.latest_movie_badge": "ULTIMO FILM",
    "card.latest_episode_badge": "ULTIMO EPISODIO",
    "card.latest_series_badge": "ULTIMA SERIE",
    "idle.spotlight": "IN EVIDENZA",
    "idle.discover": "SCOPRI",
    "search.placeholder_title": "Cerca titolo",
    "search.placeholder_genre": "Genere",
    "search.all_genres": "Tutti i generi"
  },
  nl: {
    loading: "Laden…",
    no_media: "Geen recente media gevonden",
    error: "Fout bij laden media",
    new: "Nieuw",
    minutes: "min",
    play: "Afspelen",
    pause: "Pauze",
    stop: "Stop",
    previous: "Vorige",
    next: "Volgende",
    nothing_playing: "Niets aan het spelen",
    entity_not_found: "Entiteit niet gevonden",
    rewinding: "TERUGSPOELEN",
    no_trailer: "Geen trailer beschikbaar",
    // Editor
    "editor.entity": "Entiteit",
    "editor.title": "Titel",
    "editor.show_title": "Titel tonen",
    "editor.show_subtitle": "Artiest / serie tonen",
    "editor.show_year": "Jaar tonen",
    "editor.show_runtime": "Duur tonen",
    "editor.show_rating": "Beoordeling tonen",
    "editor.show_genres": "Genre tonen",
    "editor.show_client": "Jellyfin-client tonen",
    "editor.show_device_name": "Apparaatnaam tonen",
    "editor.show_user": "Gebruiker tonen",
    "editor.show_time": "Verstreken / resterende tijd tonen",
    "editor.show_background": "Achtergrond tonen",
    "editor.use_series_image": "Gebruik serie-omslagafbeelding",
    "editor.show_media_type_badge": "Mediatype-badge tonen",
    "editor.badge_style": "Badgestijl",
    "editor.badge_style_poster": "Badge op poster (Standaard)",
    "editor.badge_style_header": "Badge in koptekst",
    "editor.badge_style_inline": "In metadata opgenomen",
    "editor.badge_style_none": "Verborgen",
    "editor.show_watched_status": "Bekeken-status tonen",
    "editor.show_date_added": "Datum toegevoegd tonen",
    "editor.show_description": "Beschrijving tonen",
    "editor.layout": "Indeling",
    "editor.layout_carousel": "Carrousel",
    "editor.layout_grid": "Raster",
    "editor.layout_list": "Lijst",
    "editor.layout_featured": "Uitgelicht",
    "editor.featured_columns_helper": "Aantal kolommen voor zijkaarten naast de hoofdposter (1 tot 4)",
    "editor.featured_rows": "Rijen",
    "editor.featured_rows_helper": "Aantal rijen zijkarten naast de hoofdposter (2 of 3)",
    "editor.featured_queue_backdrop": "Kaartachtergrond tonen",
    "editor.featured_queue_backdrop_helper": "Toon fanart-achtergrond in de kaarten",
    "editor.show_card_backdrop": "Kaartachtergrond tonen",
    "editor.show_card_backdrop_helper": "Toon fanart-achtergrond in de kaarten",
    "editor.media_type": "Mediatype",
    "editor.media_type_both": "Films & Series",
    "editor.media_type_movies_episodes": "Films en afleveringen",
    "editor.media_type_movies": "Alleen films",
    "editor.media_type_series": "Alleen series",
    "editor.media_type_episodes": "Alleen afleveringen",
    "editor.media_type_next_up": "Volgende",
    "editor.tv_content": "TV-inhoud",
    "editor.tv_content_series": "Shows / Series",
    "editor.tv_content_episodes": "Afleveringen",
    "editor.items_per_page": "Items per pagina",
    "editor.max_pages": "Max. pagina's (0 = geen limiet)",
    "editor.auto_swipe": "Auto-swipe (sec, 0 = uit)",
    "editor.new_badge_days": "Dagen badge nieuw (0 = uit)",
    "editor.click_action": "Kort indrukken (Klik)",
    "editor.hold_action": "Lang indrukken (Vasthouden)",
    "editor.double_tap_action": "Dubbel tikken",
    "editor.action_jellyfin": "Open in Jellyfin",
    "editor.action_play_browser": "Afspelen in browser",
    "editor.action_play_client": "Afspelen op Jellyfin-client",
    "editor.action_cast": "Casten naar Chromecast",
    "editor.action_more_info": "Meer informatie",
    "editor.action_trailer": "Bekijk trailer",
    "editor.action_none": "Geen actie",
    "editor.action_call_service": "Script uitvoeren",
    "editor.service_to_call": "Script",
    "editor.service_data": 'Servicegegevens (Optioneel JSON, bijv. {"player":"tv"})',
    "editor.default_cast_device": "Standaard Cast-apparaat",
    "editor.default_client_device": "Standaard Jellyfin-client",
    "editor.no_client_devices_warning": "Geen Jellyfin-clientapparaten geconfigureerd in de JellyHA-integratie. Configureer apparaten via Instellingen → Apparaten & diensten → JellyHA → Configureren.",
    "editor.enable_browser_player": '"Afspelen in browser" inschakelen',
    "editor.show_now_playing_overlay": '"Nu aan het spelen"-overlay',
    "editor.enable_custom_play_actions": "Aangepaste afspeelacties",
    "editor.custom_play_actions_helper": "Indien ingeschakeld, worden afspeeldoelen beheerd via modal_play_actions in YAML. U kunt afspelen in de browser (type: browser), Cast-apparaten (type: cast), meerdere scripts (type: script) of aangepaste labels configureren. Indien uitgeschakeld, worden de standaardinstellingen gebruikt.",
    "editor.custom_play_actions_none_configured": "Er zijn nog geen acties geselecteerd. Schakel afspelen in browser in, configureer hierboven een Cast-apparaat of script, of definieer doelen in YAML onder modal_play_actions.",
    "modal.play_on": "Afspelen op",
    "modal.play_on_client": "Afspelen op client",
    "modal.play_in_browser": "Afspelen in browser",
    "modal.cancel": "Annuleren",
    "editor.metadata_position": "Positie metadata",
    "editor.metadata_below": "Onder",
    "editor.metadata_above": "Boven",
    "editor.sort_order": "Sorteervolgorde",
    "editor.sort_date_added_desc": "Datum toegevoegd (Nieuwste)",
    "editor.sort_date_added_asc": "Datum toegevoegd (Oudste)",
    "editor.sort_title_asc": "Titel (A-Z)",
    "editor.sort_title_desc": "Titel (Z-A)",
    "editor.sort_year_desc": "Jaar (Nieuwste)",
    "editor.sort_year_asc": "Jaar (Oudste)",
    "editor.sort_last_played_desc": "Laatst gespeeld (Nieuwste)",
    "editor.sort_last_played_asc": "Laatst gespeeld (Oudste)",
    "editor.enable_pagination": "Paginering inschakelen",
    "editor.show_pagination_dots": "Paginering-stippen tonen",
    "editor.filter_watch_status": "Kijkstatus filteren",
    "editor.filter_all": "Alles",
    "editor.filter_unwatched": "Onbekeken",
    "editor.filter_watched": "Bekeken",
    "editor.filter_favorites": "Favorieten filteren",
    "editor.filter_new_items": "Nieuwe items filteren",
    "editor.columns": "Kolommen",
    "editor.rows": "Rijen",
    "editor.media_player": "Mediaspeler",
    "editor.now_playing_sensor": "Mediaspeler",
    "editor.auto": "Auto",
    "editor.show_search": "Zoekbalk tonen",
    "editor.show_controls": "Afspeelknoppen tonen",
    "editor.horizontal_alignment": "Carrousel uitlijning",
    "editor.alignment_center": "Midden",
    "editor.alignment_left": "Links",
    "editor.subtitles": "Cast-ondertitels",
    "editor.subtitles_auto": "Automatisch (Jellyfin-gebruikersprofiel)",
    "editor.subtitles_none": "Geen (Uitgeschakeld)",
    "editor.subtitles_forced_only": "Alleen geforceerd",
    "editor.subtitles_custom": "Aangepaste talenlijst",
    "editor.subtitle_languages": "Cast-ondertitelprioriteit (bijv. sl, en)",
    "editor.idle_section_title": "Ambient Showcase (bij inactiviteit)",
    "editor.idle_backdrop_cycle": "Bibliotheekmedia roteren bij inactiviteit",
    "editor.idle_cycle_interval": "Wisselinterval (seconden)",
    "editor.idle_display_mode": "Weergavestijl",
    "editor.idle_display_mode_backdrop": "Volledige achtergrond (Screensaver)",
    "editor.idle_display_mode_card": "Kaartindeling (Poster + Achtergrond)",
    "editor.playing_display_mode": "Afspeelweergavestijl",
    "editor.playing_display_mode_card": "Kaartindeling (Poster + Details)",
    "editor.playing_display_mode_full_art": "Volledige illustratie (Cinematische held)",
    "editor.playing_artwork_source": "Afspeelillustratie",
    "editor.playing_artwork_source_backdrop": "Fanart-achtergrond",
    "editor.playing_artwork_source_poster": "Poster",
    "editor.playing_artwork_fit": "Afbeeldingspassing",
    "editor.playing_artwork_fit_cover": "Vullen (Kaart vullen)",
    "editor.playing_artwork_fit_contain": "Passend (Volledige afbeelding)",
    "editor.idle_media_type": "Weer te geven mediatypes",
    "editor.idle_content_source": "Te tonen inhoud",
    "editor.idle_source_random": "Willekeurige bibliotheekmedia",
    "editor.idle_source_recent": "Onlangs toegevoegd",
    "editor.idle_source_latest_movie": "Laatst toegevoegde film",
    "editor.idle_source_latest_episode": "Laatst toegevoegde aflevering",
    "editor.idle_source_latest_both": "Laatste film en aflevering afwisselen",
    "editor.idle_recent_limit": "Aantal recente items",
    "card.latest_movie_badge": "LAATSTE FILM",
    "card.latest_episode_badge": "LAATSTE AFLEVERING",
    "card.latest_series_badge": "LAATSTE SERIE",
    "idle.spotlight": "IN DE KIJKER",
    "idle.discover": "ONTDEK",
    "search.placeholder_title": "Zoek titel",
    "search.placeholder_genre": "Genre",
    "search.all_genres": "Alle genres"
  },
  sl: {
    loading: "Nalaganje…",
    no_media: "Ni nedavnih medijev",
    error: "Napaka pri nalaganju medijev",
    new: "Novo",
    minutes: "min",
    play: "Predvajaj",
    pause: "Premor",
    stop: "Stop",
    previous: "Prejšnji",
    next: "Naslednji",
    nothing_playing: "Nič se ne predvaja",
    entity_not_found: "Entiteta ni najdena",
    rewinding: "PREVIJANJE",
    no_trailer: "Napovednik ni na voljo",
    // Editor
    "editor.entity": "Entiteta",
    "editor.title": "Naslov",
    "editor.show_title": "Prikaži naslov",
    "editor.show_subtitle": "Prikaži izvajalca / serijo",
    "editor.show_year": "Prikaži leto",
    "editor.show_runtime": "Prikaži trajanje",
    "editor.show_rating": "Prikaži oceno",
    "editor.show_genres": "Prikaži žanr",
    "editor.show_client": "Prikaži Jellyfin odjemalec",
    "editor.show_device_name": "Prikaži ime naprave",
    "editor.show_user": "Prikaži uporabnika",
    "editor.show_time": "Prikaži pretečen / preostali čas",
    "editor.show_background": "Prikaži ozadje",
    "editor.use_series_image": "Uporabi sliko naslovnice serije",
    "editor.show_media_type_badge": "Prikaži značko tipa medija",
    "editor.badge_style": "Slog značke",
    "editor.badge_style_poster": "Značka na plakatu (Privzeto)",
    "editor.badge_style_header": "Značka v glavi",
    "editor.badge_style_inline": "V vrstici z metapodatki",
    "editor.badge_style_none": "Skrito",
    "editor.show_watched_status": "Prikaži status ogleda",
    "editor.show_date_added": "Prikaži datum dodajanja",
    "editor.show_description": "Prikaži opis",
    "editor.layout": "Postavitev",
    "editor.layout_carousel": "Vrtiljak",
    "editor.layout_grid": "Mreža",
    "editor.layout_list": "Seznam",
    "editor.layout_featured": "Izpostavljeno",
    "editor.featured_columns_helper": "Število stolpcev stranskih kartic poleg glavnega plakata (1 do 4)",
    "editor.featured_rows": "Vrstice",
    "editor.featured_rows_helper": "Število vrstic stranskih kartic poleg glavnega plakata (2 ali 3)",
    "editor.featured_queue_backdrop": "Prikaži ozadje kartic",
    "editor.featured_queue_backdrop_helper": "Prikaži sliko v ozadju kartic",
    "editor.show_card_backdrop": "Prikaži ozadje kartic",
    "editor.show_card_backdrop_helper": "Prikaži sliko v ozadju kartic",
    "editor.media_type": "Tip medija",
    "editor.media_type_both": "Filmi in serije",
    "editor.media_type_movies_episodes": "Filmi in epizode",
    "editor.media_type_movies": "Samo filmi",
    "editor.media_type_series": "Samo serije",
    "editor.media_type_episodes": "Samo epizode",
    "editor.media_type_next_up": "Naslednje",
    "editor.tv_content": "TV vsebina",
    "editor.tv_content_series": "Oddaje / Serije",
    "editor.tv_content_episodes": "Epizode",
    "editor.items_per_page": "Elementov na stran",
    "editor.max_pages": "Max strani (0 = brez omejitve)",
    "editor.auto_swipe": "Samodejno drsenje (sek, 0 = izklopljeno)",
    "editor.new_badge_days": "Dnevi za značko Novo (0 = izklopljeno)",
    "editor.click_action": "Kratek pritisk (Klik)",
    "editor.hold_action": "Dolg pritisk (Drži)",
    "editor.double_tap_action": "Dvojni dotik",
    "editor.action_jellyfin": "Odpri v Jellyfin",
    "editor.action_play_browser": "Predvajaj v brskalniku",
    "editor.action_play_client": "Predvajaj na Jellyfin odjemalcu",
    "editor.action_cast": "Predvajaj na Chromecast",
    "editor.action_more_info": "Več informacij",
    "editor.action_trailer": "Poglej napovednik",
    "editor.action_none": "Brez akcije",
    "editor.action_call_service": "Zaženi skript",
    "editor.service_to_call": "Skript",
    "editor.service_data": 'Podatki servisa (Opcijski JSON, npr. {"player":"tv"})',
    "editor.default_cast_device": "Privzeta Chromecast naprava",
    "editor.default_client_device": "Privzeti Jellyfin odjemalec",
    "editor.no_client_devices_warning": "V integraciji JellyHA ni konfiguriranih Jellyfin odjemalskih naprav. Naprave konfigurirajte v Nastavitve → Naprave in storitve → JellyHA → Konfiguriraj.",
    "editor.enable_browser_player": 'Omogoči "Predvajaj v brskalniku"',
    "editor.show_now_playing_overlay": 'Prikaži "Zdaj se predvaja" prekrivanje',
    "editor.enable_custom_play_actions": "Predvajanje po meri",
    "editor.custom_play_actions_helper": "Ko je omogočeno, se cilji predvajanja v oknu z več informacijami upravljajo prek modal_play_actions v YAML. Dodate lahko predvajanje v brskalniku (type: browser), naprave Cast (type: cast), več skriptov (type: script) ali oznake po meri.",
    "editor.custom_play_actions_none_configured": "Nobeno dejanje še ni izbrano. Zgoraj omogočite predvajanje v brskalniku, izberite napravo Cast ali skript, ali pa določite cilje v YAML pod modal_play_actions.",
    "modal.play_on": "Predvajaj na",
    "modal.play_on_client": "Predvajaj na odjemalcu",
    "modal.play_in_browser": "Predvajaj v brskalniku",
    "modal.cancel": "Prekliči",
    "editor.metadata_position": "Pozicija metapodatkov",
    "editor.metadata_below": "Spodaj",
    "editor.metadata_above": "Zgoraj",
    "editor.sort_order": "Vrstni red",
    "editor.sort_date_added_desc": "Datum dodajanja (Novejši naprej)",
    "editor.sort_date_added_asc": "Datum dodajanja (Starejši naprej)",
    "editor.sort_title_asc": "Naslov (A-Z)",
    "editor.sort_title_desc": "Naslov (Z-A)",
    "editor.sort_year_desc": "Leto (Novejši naprej)",
    "editor.sort_year_asc": "Leto (Starejši naprej)",
    "editor.sort_last_played_desc": "Zadnje predvajano (Novejši naprej)",
    "editor.sort_last_played_asc": "Zadnje predvajano (Starejši naprej)",
    "editor.enable_pagination": "Omogoči oštevilčevanje",
    "editor.show_pagination_dots": "Prikaži pike oštevilčevanja",
    "editor.filter_watch_status": "Filtriraj status ogleda",
    "editor.filter_all": "Vse",
    "editor.filter_unwatched": "Neogledano",
    "editor.filter_watched": "Ogledano",
    "editor.filter_favorites": "Filtriraj priljubljene",
    "editor.filter_new_items": "Filtriraj nove elemente",
    "editor.columns": "Stolpci",
    "editor.rows": "Vrstice",
    "editor.media_player": "Predvajalnik medijev",
    "editor.now_playing_sensor": "Predvajalnik medijev",
    "editor.auto": "Avtomatsko",
    "editor.show_search": "Prikaži iskalno vrstico",
    "editor.show_controls": "Prikaži kontrolnike za predvajanje",
    "editor.horizontal_alignment": "Poravnava vrtiljaka",
    "editor.alignment_center": "Na sredino",
    "editor.alignment_left": "Levo",
    "editor.subtitles": "Chromecast podnapisi",
    "editor.subtitles_auto": "Samodejno (Uporabniški profil Jellyfin)",
    "editor.subtitles_none": "Brez (Onemogočeno)",
    "editor.subtitles_forced_only": "Samo vsiljeni",
    "editor.subtitles_custom": "Prilagojen seznam jezikov",
    "editor.subtitle_languages": "Prioriteta podnapisov (npr. sl, en)",
    "editor.idle_section_title": "Ambientni prikaz (ko ni predvajanja)",
    "editor.idle_backdrop_cycle": "Kroženje knjižnice v mirovanju",
    "editor.idle_cycle_interval": "Interval kroženja (sekunde)",
    "editor.idle_display_mode": "Slog prikaza",
    "editor.idle_display_mode_backdrop": "Celotno ozadje (Ohranjevalnik)",
    "editor.idle_display_mode_card": "Kartica (Plakat + Ozadje)",
    "editor.playing_display_mode": "Slog prikaza predvajanja",
    "editor.playing_display_mode_card": "Postavitev kartice (Plakat + Podrobnosti)",
    "editor.playing_display_mode_full_art": "Celotna umetnost (Kinematografski junak)",
    "editor.playing_artwork_source": "Slika umetnosti predvajanja",
    "editor.playing_artwork_source_backdrop": "Fanart ozadje",
    "editor.playing_artwork_source_poster": "Plakat",
    "editor.playing_artwork_fit": "Prilagajanje slike",
    "editor.playing_artwork_fit_cover": "Zapolni (Prekrij kartico)",
    "editor.playing_artwork_fit_contain": "Prilagodi (Celotna slika)",
    "editor.idle_media_type": "Vrste medijev za prikaz",
    "editor.idle_content_source": "Vsebina za prikaz v mirovanju",
    "editor.idle_source_random": "Naključna knjižnica",
    "editor.idle_source_recent": "Zadnje dodano",
    "editor.idle_source_latest_movie": "Zadnji dodani film",
    "editor.idle_source_latest_episode": "Zadnja dodana epizoda",
    "editor.idle_source_latest_both": "Izmenično zadnji film in epizoda",
    "editor.idle_recent_limit": "Število zadnjih elementov",
    "card.latest_movie_badge": "ZADNJI FILM",
    "card.latest_episode_badge": "ZADNJA EPIZODA",
    "card.latest_series_badge": "ZADNJA SERIJA",
    "idle.spotlight": "V ŽARIŠČU",
    "idle.discover": "ODKRIJTE",
    "search.placeholder_title": "Išči naslov",
    "search.placeholder_genre": "Žanr",
    "search.all_genres": "Vsi žanri"
  },
  ru: {
    loading: "Загрузка…",
    no_media: "Недавние медиа не найдены",
    error: "Ошибка загрузки медиа",
    new: "Новое",
    minutes: "мин",
    play: "Воспроизвести",
    pause: "Пауза",
    stop: "Остановить",
    previous: "Предыдущий",
    next: "Следующий",
    nothing_playing: "Ничего не воспроизводится",
    entity_not_found: "Объект не найден",
    rewinding: "ПЕРЕМОТКА",
    no_trailer: "Трейлер недоступен",
    // Editor
    "editor.entity": "Объект",
    "editor.title": "Название",
    "editor.show_title": "Показывать название",
    "editor.show_subtitle": "Показывать исполнителя / сериал",
    "editor.show_year": "Показывать год",
    "editor.show_runtime": "Показывать продолжительность",
    "editor.show_rating": "Показывать рейтинг",
    "editor.show_genres": "Показывать жанр",
    "editor.show_client": "Показывать клиент Jellyfin",
    "editor.show_device_name": "Показывать имя устройства",
    "editor.show_user": "Показывать пользователя",
    "editor.show_time": "Показывать прошедшее / оставшееся время",
    "editor.show_background": "Показывать фон",
    "editor.use_series_image": "Использовать обложку сериала",
    "editor.show_media_type_badge": "Показывать значок типа медиа",
    "editor.badge_style": "Стиль значка",
    "editor.badge_style_poster": "Значок на постере (По умолчанию)",
    "editor.badge_style_header": "Значок в заголовке",
    "editor.badge_style_inline": "В метаданных",
    "editor.badge_style_none": "Скрыто",
    "editor.show_watched_status": "Показывать статус просмотра",
    "editor.show_date_added": "Показывать дату добавления",
    "editor.show_description": "Показывать описание",
    "editor.layout": "Макет",
    "editor.layout_carousel": "Карусель",
    "editor.layout_grid": "Сетка",
    "editor.layout_list": "Список",
    "editor.layout_featured": "Витрина",
    "editor.featured_columns_helper": "Количество столбцов боковых карточек рядом с главным постером (от 1 до 4)",
    "editor.featured_rows": "Строки",
    "editor.featured_rows_helper": "Количество строк боковых карточек рядом с главным постером (2 или 3)",
    "editor.featured_queue_backdrop": "Показывать фон карточек",
    "editor.featured_queue_backdrop_helper": "Показывать арт-фон позади карточек",
    "editor.show_card_backdrop": "Показывать фон карточек",
    "editor.show_card_backdrop_helper": "Показывать арт-фон позади карточек",
    "editor.media_type": "Тип медиа",
    "editor.media_type_both": "Фильмы и Сериалы",
    "editor.media_type_movies_episodes": "Фильмы и серии",
    "editor.media_type_movies": "Только фильмы",
    "editor.media_type_series": "Только сериалы",
    "editor.media_type_episodes": "Только серии",
    "editor.media_type_next_up": "Далее",
    "editor.tv_content": "ТВ-контент",
    "editor.tv_content_series": "Шоу / Сериалы",
    "editor.tv_content_episodes": "Эпизоды",
    "editor.items_per_page": "Элементов на странице",
    "editor.max_pages": "Макс. страниц (0 = без ограничений)",
    "editor.auto_swipe": "Автопрокрутка (сек, 0 = выкл)",
    "editor.new_badge_days": 'Дней для значка "Новое" (0 = выкл)',
    "editor.click_action": "Короткое нажатие (Клик)",
    "editor.hold_action": "Долгое нажатие (Удержание)",
    "editor.double_tap_action": "Двойное нажатие",
    "editor.action_jellyfin": "Открыть в Jellyfin",
    "editor.action_play_browser": "Воспроизвести в браузере",
    "editor.action_play_client": "Воспроизвести на клиенте Jellyfin",
    "editor.action_cast": "Трансляция на Chromecast",
    "editor.action_more_info": "Больше информации",
    "editor.action_trailer": "Посмотреть трейлер",
    "editor.action_none": "Нет действия",
    "editor.action_call_service": "Запустить скрипт",
    "editor.service_to_call": "Скрипт",
    "editor.service_data": 'Данные сервиса (Опциональный JSON, напр. {"player":"tv"})',
    "editor.default_cast_device": "Устройство Cast по умолчанию",
    "editor.default_client_device": "Клиент Jellyfin по умолчанию",
    "editor.no_client_devices_warning": "В интеграции JellyHA не настроены клиентские устройства Jellyfin. Настройте устройства в Настройки → Устройства и службы → JellyHA → Настроить.",
    "editor.enable_browser_player": 'Включить "Воспроизвести в браузере"',
    "editor.show_now_playing_overlay": 'Оверлей "Сейчас играет"',
    "editor.enable_custom_play_actions": "Пользовательские действия воспроизведения",
    "editor.custom_play_actions_helper": "Если включено, цели воспроизведения настраиваются через modal_play_actions в YAML. Можно настроить воспроизведение в браузере (type: browser), устройства Cast (type: cast), несколько скриптов (type: script) или пользовательские названия. Если выключено, используются стандартные настройки.",
    "editor.custom_play_actions_none_configured": "Действия еще не выбраны. Включите воспроизведение в браузере, настройте устройство Cast или скрипт выше, либо укажите цели в YAML под modal_play_actions.",
    "modal.play_on": "Воспроизвести на",
    "modal.play_on_client": "Воспроизвести на клиенте",
    "modal.play_in_browser": "Воспроизвести в браузере",
    "modal.cancel": "Отмена",
    "editor.metadata_position": "Расположение метаданных",
    "editor.metadata_below": "Снизу",
    "editor.metadata_above": "Сверху",
    "editor.sort_order": "Порядок сортировки",
    "editor.sort_date_added_desc": "Дата добавления (Сначала новые)",
    "editor.sort_date_added_asc": "Дата добавления (Сначала старые)",
    "editor.sort_title_asc": "Название (А-Я)",
    "editor.sort_title_desc": "Название (Я-А)",
    "editor.sort_year_desc": "Год (Сначала новые)",
    "editor.sort_year_asc": "Год (Сначала старые)",
    "editor.sort_last_played_desc": "Последний просмотр (Сначала новые)",
    "editor.sort_last_played_asc": "Последний просмотр (Сначала старые)",
    "editor.enable_pagination": "Включить пагинацию",
    "editor.show_pagination_dots": "Показывать точки пагинации",
    "editor.filter_watch_status": "Фильтр просмотра",
    "editor.filter_all": "Все",
    "editor.filter_unwatched": "Непросмотренное",
    "editor.filter_watched": "Просмотренное",
    "editor.filter_favorites": "Фильтр избранного",
    "editor.filter_new_items": "Фильтр новых элементов",
    "editor.columns": "Столбцы",
    "editor.rows": "Строки",
    "editor.media_player": "Медиаплеер",
    "editor.now_playing_sensor": "Медиаплеер",
    "editor.auto": "Авто",
    "editor.show_search": "Показывать панель поиска",
    "editor.show_controls": "Показывать управление воспроизведением",
    "editor.horizontal_alignment": "Выравнивание карусели",
    "editor.alignment_center": "По центру",
    "editor.alignment_left": "Слева",
    "editor.subtitles": "Субтитры Cast",
    "editor.subtitles_auto": "Авто (Профиль пользователя Jellyfin)",
    "editor.subtitles_none": "Нет (Отключено)",
    "editor.subtitles_forced_only": "Только принудительные",
    "editor.subtitles_custom": "Пользовательский список языков",
    "editor.subtitle_languages": "Приоритет субтитров Cast (напр. sl, en)",
    "editor.idle_section_title": "Заставка библиотеки (при простое)",
    "editor.idle_backdrop_cycle": "Показывать библиотеку при простое",
    "editor.idle_cycle_interval": "Интервал смены (секунды)",
    "editor.idle_display_mode": "Стиль отображения",
    "editor.idle_display_mode_backdrop": "Полноэкранный фон (Заставка)",
    "editor.idle_display_mode_card": "Вид карточки (Постер + Фон)",
    "editor.playing_display_mode": "Стиль отображения воспроизведения",
    "editor.playing_display_mode_card": "Вид карточки (Постер + Детали)",
    "editor.playing_display_mode_full_art": "Полноэкранный арт (Кинематографичный герой)",
    "editor.playing_artwork_source": "Изображение арта воспроизведения",
    "editor.playing_artwork_source_backdrop": "Фон фанарта",
    "editor.playing_artwork_source_poster": "Постер",
    "editor.playing_artwork_fit": "Масштабирование изображения",
    "editor.playing_artwork_fit_cover": "Заполнить (По размеру карточки)",
    "editor.playing_artwork_fit_contain": "Вместить (Все изображение)",
    "editor.idle_media_type": "Типы медиа для показа",
    "editor.idle_content_source": "Контент в режиме ожидания",
    "editor.idle_source_random": "Случайные медиа",
    "editor.idle_source_recent": "Недавно добавленные",
    "editor.idle_source_latest_movie": "Последний добавленный фильм",
    "editor.idle_source_latest_episode": "Последняя добавленная серия",
    "editor.idle_source_latest_both": "Чередовать фильм и серию",
    "editor.idle_recent_limit": "Количество недавних элементов",
    "card.latest_movie_badge": "ПОСЛЕДНИЙ ФИЛЬМ",
    "card.latest_episode_badge": "ПОСЛЕДНЯЯ СЕРИЯ",
    "card.latest_series_badge": "ПОСЛЕДНИЙ СЕРИАЛ",
    "idle.spotlight": "В ЦЕНТРЕ ВНИМАНИЯ",
    "idle.discover": "ОБЗОР",
    "search.placeholder_title": "Поиск по названию",
    "search.placeholder_genre": "Жанр",
    "search.all_genres": "Все жанры"
  }
};
function d(e, t, i) {
  if (!t) return i || "";
  const a = (e || "en").split("-")[0].toLowerCase();
  return xt[a]?.[t] ? xt[a][t] : xt.en?.[t] ? xt.en[t] : i !== void 0 ? i : "";
}
function It(e) {
  if (!e || typeof e != "string") return !1;
  const t = e.trim();
  if (/^vnd\.youtube:[a-zA-Z0-9_-]{5,20}$/i.test(t))
    return !0;
  try {
    const i = new URL(t);
    return i.protocol === "https:" || i.protocol === "http:";
  } catch {
    return !1;
  }
}
function Ai(e) {
  if (!e || typeof e != "string") return !1;
  const t = e.trim();
  if (!t) return !1;
  if (t.startsWith("/"))
    return !t.startsWith("//") && !t.startsWith("/\\");
  try {
    const i = new URL(t);
    return i.protocol === "https:" || i.protocol === "http:";
  } catch {
    return !1;
  }
}
function he(e, t = "_blank") {
  return It(e) ? typeof window > "u" || typeof window.open != "function" ? null : window.open(e.trim(), t, "noopener,noreferrer") : (console.warn("Blocked opening unsafe URL:", e), null);
}
const Fe = /* @__PURE__ */ new Map(), ma = 100;
function Ii(e, t) {
  if (Fe.size >= ma) {
    const i = Fe.keys().next().value;
    i && Fe.delete(i);
  }
  Fe.set(e, t);
}
function Ei(e, t) {
  if (typeof document > "u") return null;
  try {
    const i = document.createElement("canvas");
    i.width = 50, i.height = 50;
    const a = i.getContext("2d");
    if (!a) return t;
    a.drawImage(e, 0, 0, 50, 50);
    const s = a.getImageData(0, 0, 50, 50).data;
    let o = 0, r = 0, n = 0, c = 0;
    for (let u = 0; u < s.length; u += 16) {
      const _ = s[u], m = s[u + 1], g = s[u + 2], b = Math.max(_, m, g), y = Math.min(_, m, g), v = b === 0 ? 0 : (b - y) / b, w = b / 255;
      v > c && w > 0.15 && w < 0.95 && (c = v, o = _, r = m, n = g);
    }
    let h = t;
    if (c > 0.1) {
      const u = o / 255, _ = r / 255, m = n / 255, g = Math.max(u, _, m), b = Math.min(u, _, m);
      let y = 0;
      const v = (g + b) / 2, w = g - b, x = w === 0 ? 0 : w / (1 - Math.abs(2 * v - 1));
      w !== 0 && (g === u ? y = ((_ - m) / w + (_ < m ? 6 : 0)) * 60 : g === _ ? y = ((m - u) / w + 2) * 60 : y = ((u - _) / w + 4) * 60);
      const k = Math.max(v * 100, 70), P = Math.max(x * 100, 60);
      h = `hsl(${Math.round(y)}, ${Math.round(P)}%, ${Math.round(k)}%)`;
    }
    return h;
  } catch {
    return null;
  }
}
function Mi(e, t, i = "var(--primary-color)") {
  if (!t) return null;
  const a = Fe.get(t);
  if (a) return a;
  if (!e || !e.complete || !e.naturalWidth) return null;
  const s = Ei(e, i);
  return s && Ii(t, s), s;
}
function Gt(e, t, i = "var(--primary-color)") {
  if (!e) return null;
  const a = Fe.get(e);
  if (a)
    return a;
  if (typeof Image > "u" || typeof document > "u")
    return null;
  const s = new Image();
  return s.crossOrigin = "anonymous", s.onload = () => {
    const o = Ei(s, i) ?? i;
    Ii(e, o), t(o);
  }, s.onerror = () => {
    t(i);
  }, s.src = e, null;
}
const Yt = "rgba(0, 0, 0, 0.45)", Ve = "blur(3px)", zi = "#14161f", Di = "24px", Kt = "var(--ha-card-border, var(--ha-card-border-width, 1px) solid var(--ha-card-border-color, var(--divider-color, rgba(255, 255, 255, 0.14))))", Xt = "0 24px 72px rgba(0, 0, 0, 0.8)";
var fa = Object.defineProperty, ba = Object.getOwnPropertyDescriptor, K = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? ba(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && fa(t, i, s), s;
};
const wt = 270, mi = "jellyha_roulette_muted", ya = 30 * 24 * 60 * 60 * 1e3;
function kt(e, t, i = Date.now()) {
  return e.filter((a) => {
    if (a.type !== "Movie" || t.unwatchedOnly && a.is_played === !0 || t.favoritesOnly && a.is_favorite !== !0)
      return !1;
    if (t.newlyAddedOnly) {
      const s = a.date_added ? Date.parse(a.date_added) : NaN;
      if (Number.isNaN(s) || i - s > ya)
        return !1;
    }
    if (t.maxRuntime > 0) {
      const s = a.runtime_minutes ?? 0;
      if (s <= 0 || s > t.maxRuntime)
        return !1;
    }
    if (t.minRating > 0 && (a.rating ?? a.community_rating ?? 0) < t.minRating || t.genre && (!a.genres || !a.genres.includes(t.genre)))
      return !1;
    if (t.decade) {
      const s = a.year ?? 0;
      if (s <= 0 || t.decade === "2020s" && s < 2020 || t.decade === "2010s" && (s < 2010 || s > 2019) || t.decade === "2000s" && (s < 2e3 || s > 2009) || t.decade === "1990s_older" && s >= 2e3) return !1;
    }
    return !0;
  });
}
function va(e, t, i = Math.random) {
  if (!e.length)
    return { item: null, seenIds: /* @__PURE__ */ new Set() };
  let a = e.filter((n) => !t.has(n.id));
  const s = new Set(t);
  a.length === 0 && (s.clear(), a = e);
  const o = Math.min(a.length - 1, Math.floor(i() * a.length)), r = a[o];
  return s.add(r.id), { item: r, seenIds: s };
}
function Oe(e) {
  return e && (e.startsWith("/") || It(e)) ? e : "";
}
function $t(e, t = 700) {
  return !e || typeof Image > "u" ? Promise.resolve() : new Promise((i) => {
    let a = !1;
    const s = () => {
      a || (a = !0, i());
    }, o = window.setTimeout(s, t), r = new Image();
    r.onload = () => {
      window.clearTimeout(o), typeof r.decode == "function" ? r.decode().catch(() => {
      }).finally(s) : s();
    }, r.onerror = () => {
      window.clearTimeout(o), s();
    }, r.src = e;
  });
}
function fe(e, t) {
  try {
    window.dispatchEvent(new CustomEvent("haptic", { detail: e }));
  } catch {
  }
  try {
    typeof navigator < "u" && typeof navigator.vibrate == "function" && t && navigator.vibrate(t);
  } catch {
  }
}
let V = class extends G {
  constructor() {
    super(), this.lang = "en", this._open = !1, this._suspended = !1, this._allItems = [], this._filters = {
      unwatchedOnly: !0,
      favoritesOnly: !1,
      newlyAddedOnly: !1,
      maxRuntime: 0,
      minRating: 0,
      genre: "",
      decade: ""
    }, this._reelSlots = [{ kind: "mystery" }], this._revealedItem = null, this._hasSpun = !1, this._spinCount = 0, this._poolSize = 0, this._spinning = !1, this._justLanded = !1, this._haloColor = "", this._muted = !1, this._seenIds = /* @__PURE__ */ new Set(), this._rafId = null, this._chimeTimer = null, this._spinSeq = 0, this._activeAnimSeq = 0, this._currentOffset = 0, this._audioCtx = null, this._handleKeyDown = (e) => {
      e.key === "Escape" && this._open && !this._suspended && this.close();
    };
    try {
      this._muted = window.localStorage?.getItem(mi) === "true";
    } catch {
      this._muted = !1;
    }
  }
  _applyStripTransform(e) {
    this._currentOffset = e;
    const t = this.renderRoot?.querySelector(".reel-strip");
    t && (t.style.transform = `translate3d(0, -${e}px, 0)`);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._stopAnim(), window.removeEventListener("keydown", this._handleKeyDown), this._open && (document.body.style.overflow = "");
  }
  _stopAnim() {
    this._rafId !== null && (window.cancelAnimationFrame(this._rafId), this._rafId = null), this._chimeTimer !== null && (window.clearTimeout(this._chimeTimer), this._chimeTimer = null);
  }
  _ensureAudioCtx() {
    if (this._muted) return null;
    try {
      const e = window.AudioContext || window.webkitAudioContext;
      return e ? (this._audioCtx || (this._audioCtx = new e()), this._audioCtx.state === "suspended" && this._audioCtx.resume().catch(() => {
      }), this._audioCtx) : null;
    } catch {
      return null;
    }
  }
  /**
   * Synchronously unlock AudioContext inside a direct user tap/click gesture
   * so mobile browsers (Android Chrome / iOS Safari) play sound from tick #1.
   */
  _unlockAudio() {
    const e = this._ensureAudioCtx();
    if (e)
      try {
        const t = e.createBuffer(1, 1, 22050), i = e.createBufferSource();
        i.buffer = t, i.connect(e.destination), i.start(0);
      } catch {
      }
  }
  _playTickSound(e) {
    const t = this._ensureAudioCtx();
    if (t)
      try {
        const i = t.currentTime, a = t.createOscillator(), s = t.createGain(), o = 760 - e * 300;
        a.type = "triangle", a.frequency.setValueAtTime(o, i), a.frequency.exponentialRampToValueAtTime(160, i + 0.03), s.gain.setValueAtTime(0.07, i), s.gain.exponentialRampToValueAtTime(1e-3, i + 0.035), a.connect(s), s.connect(t.destination), a.start(i), a.stop(i + 0.04);
      } catch {
      }
  }
  _playLockSound() {
    const e = this._ensureAudioCtx();
    if (e)
      try {
        const t = e.currentTime, i = e.createOscillator(), a = e.createGain();
        i.type = "triangle", i.frequency.setValueAtTime(340, t), i.frequency.exponentialRampToValueAtTime(95, t + 0.055), a.gain.setValueAtTime(0.11, t), a.gain.exponentialRampToValueAtTime(1e-3, t + 0.065), i.connect(a), a.connect(e.destination), i.start(t), i.stop(t + 0.07);
      } catch {
      }
  }
  _playJackpotSound() {
    const e = this._ensureAudioCtx();
    if (e)
      try {
        const t = e.currentTime;
        [523.25, 659.25, 783.99, 1046.5].forEach((a, s) => {
          const o = e.createOscillator(), r = e.createGain(), n = t + s * 0.055;
          o.type = "sine", o.frequency.setValueAtTime(a, n), r.gain.setValueAtTime(1e-3, n), r.gain.linearRampToValueAtTime(0.075, n + 0.014), r.gain.exponentialRampToValueAtTime(1e-3, n + 0.32), o.connect(r), r.connect(e.destination), o.start(n), o.stop(n + 0.34);
        });
      } catch {
      }
  }
  _toggleMute() {
    this._muted = !this._muted, fe("selection", 8);
    try {
      window.localStorage?.setItem(mi, String(this._muted));
    } catch {
    }
  }
  open(e, t = [], i) {
    this._spinSeq++, this._activeAnimSeq++, this._stopAnim(), this._allItems = e.filter((a) => a.type === "Movie"), this._onDetails = i?.onDetails || i?.onPlay, this._seenIds.clear(), this._revealedItem = null, this._hasSpun = !1, this._spinCount = 0, this._haloColor = "", this._spinning = !1, this._justLanded = !1, this._suspended = !1, this._reelSlots = [{ kind: "mystery" }], this._currentOffset = 0, this._poolSize = kt(this._allItems, this._filters).length, this._open = !0, document.body.style.overflow = "hidden", window.addEventListener("keydown", this._handleKeyDown), this.updateComplete.then(() => this._applyStripTransform(0));
  }
  /** Restore the Roulette modal when returning from the More Information modal. */
  resume() {
    this._open && (this._suspended = !1, document.body.style.overflow = "hidden");
  }
  close() {
    this._spinSeq++, this._activeAnimSeq++, this._stopAnim(), this._open = !1, this._suspended = !1, this._spinning = !1, this._justLanded = !1, document.body.style.overflow = "", window.removeEventListener("keydown", this._handleKeyDown);
  }
  _getAvailableGenres() {
    const e = /* @__PURE__ */ new Set();
    for (const t of this._allItems)
      for (const i of t.genres || [])
        i && e.add(i);
    return Array.from(e).sort((t, i) => t.localeCompare(i));
  }
  /** Update filters WITHOUT auto-spinning; only updates match count & resets seen pool. */
  _updateFilters(e) {
    if (this._spinning) return;
    fe("selection", 8);
    const t = { ...this._filters, ...e };
    e.favoritesOnly === !0 && t.unwatchedOnly && kt(this._allItems, t).length === 0 && (t.unwatchedOnly = !1), this._filters = t, this._seenIds.clear(), this._poolSize = kt(this._allItems, t).length;
  }
  _buildDecoys(e, t, i, a) {
    const s = e.filter((n) => n.id !== t.id), o = e.length <= 3 ? e : s.length > 0 ? s : e, r = [];
    for (let n = 0; n < a; n++) {
      const c = r.length > 0 ? r[r.length - 1].id : i, h = n === a - 1, u = o.filter((m) => !(o.length > 1 && c && m.id === c || h && s.length > 0 && m.id === t.id)), _ = u.length > 0 ? u : s.length > 0 ? s : o;
      r.push(_[Math.floor(Math.random() * _.length)]);
    }
    return r;
  }
  async _spin() {
    this._unlockAudio();
    const e = ++this._spinSeq, t = this._spinning && this._rafId !== null;
    t || this._stopAnim();
    const i = kt(this._allItems, this._filters);
    if (this._poolSize = i.length, i.length === 0) {
      this._stopAnim(), this._spinning = !1, this._justLanded = !1, this._revealedItem = null;
      return;
    }
    const { item: a, seenIds: s } = va(i, this._seenIds);
    if (this._seenIds = s, !a) return;
    const o = 4500 + Math.random() * 2e3, r = Math.round(24 + (o - 4500) / 2e3 * 12), n = t ? Array.from(
      new Map(
        this._reelSlots.filter((S) => S.kind === "movie").map((S) => [S.item.id, S.item])
      ).values()
    ) : [], c = t && n.length >= 2, u = [...i.filter((S) => S.id !== a.id)].sort(() => Math.random() - 0.5), _ = c ? n : i.length <= 3 ? i : u.slice(0, Math.min(10, u.length)), m = _.filter((S) => S.id !== a.id), g = m.length > 0 ? m[Math.floor(Math.random() * m.length)] : a;
    if (fe("medium", 16), t || (this._spinning = !0, this._justLanded = !1, this._haloColor = ""), c)
      $t(Oe(a.poster_url), 2500), $t(Oe(a.backdrop_url), 2500);
    else {
      const S = Array.from(
        new Set(
          [
            ...this._revealedItem ? [this._revealedItem] : [],
            a,
            g,
            ..._
          ].map((L) => Oe(L.poster_url)).filter(Boolean)
        )
      );
      if (await Promise.all([
        $t(Oe(a.backdrop_url), 900),
        ...S.map((L) => $t(L, 1200))
      ]), e !== this._spinSeq || !this._open) return;
    }
    let b = { kind: "mystery" }, y = null;
    if (t && this._reelSlots.length > 0) {
      const S = Math.max(
        0,
        Math.min(this._reelSlots.length - 1, Math.round(this._currentOffset / wt))
      );
      b = this._reelSlots[S], y = b.kind === "movie" ? b.item.id : null;
    } else this._revealedItem && (b = { kind: "movie", item: this._revealedItem }, y = this._revealedItem.id);
    const v = ++this._activeAnimSeq;
    this._stopAnim();
    const w = this._buildDecoys(_, a, y, r), x = [
      b,
      ...w.map((S) => ({ kind: "movie", item: S })),
      { kind: "movie", item: a },
      { kind: "movie", item: g }
    ], k = x.length - 2, P = k * wt;
    if (this._revealedItem = null, this._justLanded = !1, this._haloColor = "", this._spinning = !0, this._reelSlots = x, this._currentOffset = 0, await this.updateComplete, v !== this._activeAnimSeq || !this._open) return;
    this._applyStripTransform(0);
    const $ = this.renderRoot?.querySelector(".reel-strip"), T = 10, C = 0.955, O = (k - 0.5) * wt, X = performance.now();
    let Z = 0, J = !1;
    const M = (S) => {
      if (v !== this._activeAnimSeq || !this._open) return;
      const L = S - X, A = Math.min(1, L / o);
      let te;
      if (A <= C) {
        const z = A / C, H = 1 - Math.pow(1 - z, 2.7), q = z < 0.1 ? z / 0.1 * (z / 0.1) * (3 - 2 * (z / 0.1)) : 1;
        te = H * (0.35 + 0.65 * q) * (P + T);
      } else {
        const z = (A - C) / (1 - C), H = 0.5 - 0.5 * Math.cos(Math.PI * z);
        te = P + T * (1 - H);
      }
      this._currentOffset = te, $ && ($.style.transform = `translate3d(0, -${te.toFixed(2)}px, 0)`);
      const E = Math.min(k - 1, Math.floor(te / wt));
      if (E > Z && (Z = E, this._playTickSound(A), fe("selection", 10)), !J && te >= O && A < C && (J = !0, this._playTickSound(0.92), fe("selection", 12)), A < 1)
        this._rafId = window.requestAnimationFrame(M);
      else {
        if (this._rafId = null, e !== this._spinSeq) return;
        this._currentOffset = P, $ && ($.style.transform = `translate3d(0, -${P}px, 0)`);
        try {
          const H = this.renderRoot?.querySelectorAll(".reel-slot img")?.[k - 1], q = this.renderRoot?.querySelector(
            `.reel-slot[data-idx="${k}"] img`
          ), ue = Mi(q || H || null);
          ue && (this._haloColor = ue);
        } catch {
        }
        this._spinning = !1, this._hasSpun = !0, this._spinCount += 1, this._revealedItem = a, this._justLanded = !0, this._playLockSound(), fe("medium", 20), this._chimeTimer = window.setTimeout(() => {
          this._chimeTimer = null, !(v !== this._activeAnimSeq || e !== this._spinSeq || !this._open) && (this._playJackpotSound(), fe("success", [25, 35, 55]));
        }, 150);
      }
    };
    this._rafId = window.requestAnimationFrame(M);
  }
  _handleReelClick() {
    this._poolSize !== 0 && this._spin();
  }
  _handleOpenDetails() {
    if (!this._revealedItem || this._spinning) return;
    fe("light", 12);
    const e = this._revealedItem;
    this._suspended = !0, this._onDetails ? this._onDetails(e) : this.dispatchEvent(
      new CustomEvent("roulette-details", {
        detail: { item: e },
        bubbles: !0,
        composed: !0
      })
    );
  }
  render() {
    if (!this._open || this._suspended) return p;
    const e = this._getAvailableGenres(), t = this._revealedItem, i = t ? Oe(t.backdrop_url || t.poster_url) : "", a = this._hasSpun ? d(this.lang, "roulette.reroll") || "Spin Again" : d(this.lang, "roulette.spin") || "Spin", s = [
      { dx: "-95px", dy: "-115px", c: "#ffd54f" },
      { dx: "98px", dy: "-105px", c: "#fff176" },
      { dx: "-108px", dy: "14px", c: "#ffd54f" },
      { dx: "112px", dy: "20px", c: "#ffffff" },
      { dx: "-80px", dy: "125px", c: "#ffd54f" },
      { dx: "86px", dy: "118px", c: "#fff176" },
      { dx: "0px", dy: "-145px", c: "#ffffff" },
      { dx: "0px", dy: "148px", c: "#ffd54f" }
    ];
    return l`
      <div
        class="backdrop"
        @click=${(o) => {
      o.target === o.currentTarget && this.close();
    }}
      >
        <div
          class="dialog"
          role="dialog"
          aria-modal="true"
          aria-label="${d(this.lang, "roulette.title") || "Movie Roulette"}"
        >
          <div
            class="fanart-bg ${i && !this._spinning ? "visible" : ""}"
            style=${i ? `background-image: url('${i}')` : ""}
          ></div>
          <div class="fanart-scrim"></div>

          <div class="dialog-inner">
            <div class="header">
              <h3 class="title">
                <ha-icon
                  icon="mdi:dice-multiple"
                  class=${this._spinning ? "spinning-dice" : ""}
                ></ha-icon>
                <span>${d(this.lang, "roulette.title") || "Movie Roulette"}</span>
              </h3>
              <div class="header-actions">
                <button
                  class="action-btn"
                  @click=${this._toggleMute}
                  title=${this._muted ? "Unmute reel sounds" : "Mute reel sounds"}
                  aria-label=${this._muted ? "Unmute" : "Mute"}
                >
                  <ha-icon icon=${this._muted ? "mdi:volume-off" : "mdi:volume-high"}></ha-icon>
                </button>
                <button class="action-btn" @click=${this.close} aria-label="Close">
                  <ha-icon icon="mdi:close"></ha-icon>
                </button>
              </div>
            </div>

            <div class="filters">
              <button
                class="chip unwatched-chip ${this._filters.unwatchedOnly ? "active" : ""}"
                @click=${() => this._updateFilters({ unwatchedOnly: !this._filters.unwatchedOnly })}
                title="${d(this.lang, "roulette.unwatched") || "Unwatched"}"
              >
                ${d(this.lang, "roulette.unwatched") || "Unwatched"}
              </button>
              <button
                class="action-btn favorite-btn ${this._filters.favoritesOnly ? "active" : ""}"
                @click=${() => this._updateFilters({ favoritesOnly: !this._filters.favoritesOnly })}
                title="${d(this.lang, "roulette.favorites") || "Favorites"}"
                aria-label="${d(this.lang, "roulette.favorites") || "Favorites"}"
              >
                <ha-icon icon=${this._filters.favoritesOnly ? "mdi:heart" : "mdi:heart-outline"}></ha-icon>
              </button>
              <button
                class="chip ${this._filters.newlyAddedOnly ? "active" : ""}"
                @click=${() => this._updateFilters({ newlyAddedOnly: !this._filters.newlyAddedOnly })}
              >
                ${d(this.lang, "roulette.new") || "New"}
              </button>
              <button
                class="chip ${this._filters.maxRuntime === 90 ? "active" : ""}"
                @click=${() => this._updateFilters({ maxRuntime: this._filters.maxRuntime === 90 ? 0 : 90 })}
              >
                &lt; 90m
              </button>
              <button
                class="chip ${this._filters.maxRuntime === 120 ? "active" : ""}"
                @click=${() => this._updateFilters({ maxRuntime: this._filters.maxRuntime === 120 ? 0 : 120 })}
              >
                &lt; 120m
              </button>
              <button
                class="chip ${this._filters.minRating === 7 ? "active" : ""}"
                @click=${() => this._updateFilters({ minRating: this._filters.minRating === 7 ? 0 : 7 })}
              >
                ★ 7+
              </button>
              <button
                class="chip ${this._filters.minRating === 8 ? "active" : ""}"
                @click=${() => this._updateFilters({ minRating: this._filters.minRating === 8 ? 0 : 8 })}
              >
                ★ 8+
              </button>
            </div>

            <div class="dropdown-row">
              ${e.length > 0 ? l`
                    <select
                      class="filter-select"
                      .value=${this._filters.genre}
                      @change=${(o) => this._updateFilters({ genre: o.target.value })}
                    >
                      <option value="" ?selected=${this._filters.genre === ""}>
                        ${d(this.lang, "roulette.all_genres") || "All Genres"}
                      </option>
                      ${e.map(
      (o) => l`<option value=${o} ?selected=${this._filters.genre === o}>${o}</option>`
    )}
                    </select>
                  ` : p}
              <select
                class="filter-select"
                .value=${this._filters.decade}
                @change=${(o) => this._updateFilters({ decade: o.target.value })}
              >
                <option value="" ?selected=${this._filters.decade === ""}>
                  ${d(this.lang, "roulette.all_decades") || "All Decades"}
                </option>
                <option value="2020s" ?selected=${this._filters.decade === "2020s"}>2020s</option>
                <option value="2010s" ?selected=${this._filters.decade === "2010s"}>2010s</option>
                <option value="2000s" ?selected=${this._filters.decade === "2000s"}>2000s</option>
                <option value="1990s_older" ?selected=${this._filters.decade === "1990s_older"}>90s &amp; Older</option>
              </select>
            </div>

            <div
              class="casino-stage ${this._spinning ? "spinning" : ""} ${this._justLanded && !this._spinning ? "landed" : ""}"
              style=${this._haloColor ? `--cinema-halo: ${this._haloColor};` : ""}
            >
              <div class="jackpot-ribbon">
                <svg
                  class="ticket-bg"
                  viewBox="0 0 240 62"
                  preserveAspectRatio="none"
                  aria-hidden="true"
                >
                  <defs>
                    <linearGradient id="ticketFill" x1="0" y1="0" x2="1" y2="0">
                      <stop offset="0%" stop-color="#c9972e" />
                      <stop offset="16%" stop-color="#deb147" />
                      <stop offset="38%" stop-color="#fbe49a" />
                      <stop offset="54%" stop-color="#deb045" />
                      <stop offset="70%" stop-color="#be8a23" />
                      <stop offset="87%" stop-color="#f2d57c" />
                      <stop offset="100%" stop-color="#c38e26" />
                    </linearGradient>
                    <linearGradient id="ticketBevel" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stop-color="rgba(255, 250, 224, 0.55)" />
                      <stop offset="12%" stop-color="rgba(255, 250, 224, 0.05)" />
                      <stop offset="88%" stop-color="rgba(45, 26, 4, 0.06)" />
                      <stop offset="100%" stop-color="rgba(45, 26, 4, 0.42)" />
                    </linearGradient>
                    <pattern id="brushedGold" width="240" height="2.5" patternUnits="userSpaceOnUse">
                      <line x1="0" y1="0.5" x2="240" y2="0.5" stroke="rgba(255,250,220,0.14)" stroke-width="0.5" />
                      <line x1="0" y1="1.8" x2="240" y2="1.8" stroke="rgba(75,46,8,0.08)" stroke-width="0.5" />
                    </pattern>
                    <clipPath id="ticketClip">
                      <path d="M 9,2 H 171.5 A 4.5,4.5 0 0 0 180.5,2 H 231 A 7,7 0 0 0 238,9 V 22 A 9,9 0 0 0 238,40 V 53 A 7,7 0 0 0 231,60 H 180.5 A 4.5,4.5 0 0 0 171.5,60 H 9 A 7,7 0 0 0 2,53 V 40 A 9,9 0 0 0 2,22 V 9 A 7,7 0 0 0 9,2 Z" />
                    </clipPath>
                  </defs>
                  <path
                    d="M 9,2 H 171.5 A 4.5,4.5 0 0 0 180.5,2 H 231 A 7,7 0 0 0 238,9 V 22 A 9,9 0 0 0 238,40 V 53 A 7,7 0 0 0 231,60 H 180.5 A 4.5,4.5 0 0 0 171.5,60 H 9 A 7,7 0 0 0 2,53 V 40 A 9,9 0 0 0 2,22 V 9 A 7,7 0 0 0 9,2 Z"
                    fill="url(#ticketFill)"
                    stroke="#f9e293"
                    stroke-width="1.2"
                    vector-effect="non-scaling-stroke"
                  />
                  <rect x="0" y="0" width="240" height="62" fill="url(#ticketBevel)" clip-path="url(#ticketClip)" />
                  <rect x="0" y="0" width="240" height="62" fill="url(#brushedGold)" clip-path="url(#ticketClip)" />
                  <path
                    d="M 13,7.5 H 168.5 M 183.5,7.5 H 227 A 10,10 0 0 0 232.5,13 V 18.5 A 12.5,12.5 0 0 0 232.5,43.5 V 49 A 10,10 0 0 0 227,54.5 H 183.5 M 168.5,54.5 H 13 A 10,10 0 0 0 7.5,49 V 43.5 A 12.5,12.5 0 0 0 7.5,18.5 V 13 A 10,10 0 0 0 13,7.5"
                    fill="none"
                    stroke="rgba(68, 42, 8, 0.55)"
                    stroke-width="1.05"
                    stroke-dasharray="3.5 2.8"
                    vector-effect="non-scaling-stroke"
                  />
                  <line
                    x1="176"
                    y1="9"
                    x2="176"
                    y2="53"
                    stroke="rgba(68, 42, 8, 0.58)"
                    stroke-width="1.15"
                    stroke-dasharray="3.5 2.8"
                    vector-effect="non-scaling-stroke"
                  />
                </svg>
                <div class="ticket-content">
                  <span class="ticket-main">
                    ${d(this.lang, "roulette.pick_badge") || "Tonight's Pick"}
                  </span>
                  <span class="ticket-stub">
                    ${this._spinning ? l`#<span class="stub-spinner">?</span>` : this._spinCount > 0 ? `#${this._spinCount}` : "#"}
                  </span>
                </div>
              </div>

              <div class="marquee-lights">
                ${[0, 1, 2, 3, 4, 5, 6, 7, 8].map(() => l`<span class="bulb"></span>`)}
              </div>

              ${this._poolSize === 0 ? l`
                    <div class="empty">
                      ${d(this.lang, "roulette.empty_hint") || "No movies match these filters."}
                    </div>
                  ` : l`
                    <div class="reel-housing">
                      <span class="pointer">▸</span>
                      <div class="reel-wrapper" @click=${this._handleReelClick}>
                        <div class="reel-viewport">
                          <div
                            class="reel-strip"
                            style="transform: translate3d(0, -${this._currentOffset}px, 0);"
                          >
                            ${this._reelSlots.map((o, r) => {
      if (o.kind === "mystery")
        return l`
                                  <div class="reel-slot" data-idx=${r}>
                                    <div class="mystery-card">
                                      <span class="mystery-mark">?</span>
                                    </div>
                                  </div>
                                `;
      const n = Oe(o.item.poster_url);
      return l`
                                <div class="reel-slot" data-idx=${r}>
                                  ${n ? l`<img src=${n} alt=${o.item.name} decoding="sync" />` : p}
                                </div>
                              `;
    })}
                          </div>
                          <div class="sheen"></div>
                        </div>

                        ${this._justLanded && !this._spinning ? l`
                              <div class="sparkles">
                                ${s.map(
      (o) => l`
                                    <span
                                      class="spark"
                                      style="--dx: ${o.dx}; --dy: ${o.dy}; --spark-color: ${o.c};"
                                    ></span>
                                  `
    )}
                              </div>
                            ` : p}
                      </div>
                      <span class="pointer">◂</span>
                    </div>

                    <div class="result-title-area">
                      ${this._spinning ? l`
                            <div class="spinning-text">
                              ${Array.from(
      (d(this.lang, "roulette.spinning") || "Spinning").replace(/[.…]+$/, "")
    ).map(
      (o, r) => l`
                                  <span
                                    class="spin-char"
                                    style="animation-delay: ${(r * 0.16).toFixed(2)}s"
                                    >${o === " " ? " " : o}</span
                                  >
                                `
    )}
                            </div>
                          ` : t ? l`
                              <div class="movie-title" @click=${this._handleOpenDetails}>
                                ${t.name}
                              </div>
                              <div class="movie-subtitle">
                                ${this._poolSize} ${d(this.lang, "roulette.matching_movies") || "matching movies"}
                              </div>
                            ` : l`
                              <div class="ready-text" @click=${() => void this._spin()}>
                                ${d(this.lang, "roulette.ready_title") || "Ready to Roll?"}
                              </div>
                              <div class="movie-subtitle">
                                ${this._poolSize} ${d(this.lang, "roulette.matching_movies") || "matching movies"}
                              </div>
                            `}
                    </div>
                  `}
            </div>

            <div class="actions">
              <button
                class="spin-btn"
                ?disabled=${this._poolSize === 0 || this._spinning}
                @click=${() => void this._spin()}
              >
                <ha-icon icon="mdi:dice-multiple"></ha-icon>
                <span>${a}</span>
              </button>
              <button
                class="primary-play-btn"
                ?disabled=${!t || this._spinning}
                @click=${this._handleOpenDetails}
              >
                <ha-icon icon="mdi:play"></ha-icon>
                <span>${d(this.lang, "roulette.watch") || "Watch / Details"}</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    `;
  }
};
V.styles = re`
    :host {
      display: block;
    }
    .backdrop {
      position: fixed;
      inset: 0;
      z-index: 99999;
      background: ${ye(Yt)};
      backdrop-filter: ${ye(Ve)};
      -webkit-backdrop-filter: ${ye(Ve)};
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 12px;
      animation: fadeIn 0.2s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; }
      to { opacity: 1; }
    }
    .dialog {
      position: relative;
      width: 100%;
      max-width: 460px;
      max-height: 94vh;
      overflow-y: auto;
      overflow-x: hidden;
      scrollbar-width: none;
      background: ${ye(zi)};
      color: var(--primary-text-color, #fff);
      border-radius: ${ye(Di)};
      border: ${ye(Kt)};
      box-shadow: ${ye(Xt)};
      padding: 16px 18px 18px;
      box-sizing: border-box;
    }
    .dialog::-webkit-scrollbar {
      display: none;
    }

    /* Full visible movie fanart backdrop */
    .fanart-bg {
      position: absolute;
      inset: 0;
      background-size: cover;
      background-position: center 22%;
      opacity: 0;
      transform: scale(1.04);
      transition: opacity 0.55s ease, transform 0.7s ease;
      pointer-events: none;
      z-index: 0;
    }
    .fanart-bg.visible {
      opacity: 0.6;
      transform: scale(1);
    }
    .fanart-scrim {
      position: absolute;
      inset: 0;
      background: radial-gradient(
        ellipse at 50% 42%,
        rgba(20, 22, 31, 0.22) 0%,
        rgba(20, 22, 31, 0.68) 65%,
        rgba(20, 22, 31, 0.9) 100%
      );
      pointer-events: none;
      z-index: 0;
    }
    .dialog-inner {
      position: relative;
      z-index: 1;
    }

    /* Header */
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 12px;
    }
    .title {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 1.08rem;
      font-weight: 700;
      margin: 0;
      letter-spacing: 0.3px;
      background: linear-gradient(90deg, #fff6d6 0%, #f5c85c 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
    }
    .title ha-icon {
      color: #f5c85c;
      --mdc-icon-size: 22px;
    }
    .title ha-icon.spinning-dice {
      animation: diceRoll 0.45s linear infinite;
    }
    @keyframes diceRoll {
      0% { transform: rotate(0deg) scale(1); }
      50% { transform: rotate(180deg) scale(1.15); }
      100% { transform: rotate(360deg) scale(1); }
    }
    .header-actions {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .action-btn {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 34px;
      height: 34px;
      border-radius: 50%;
      border: 1px solid rgba(255, 255, 255, 0.16);
      cursor: pointer;
      background: rgba(255, 255, 255, 0.08);
      color: #d0d4e0;
      transition: all 0.2s ease;
      padding: 0;
    }
    .action-btn:hover {
      background: rgba(255, 255, 255, 0.2);
      color: #ffffff;
      border-color: rgba(255, 255, 255, 0.35);
      transform: translateY(-1px);
    }
    .action-btn:active {
      transform: scale(0.92);
    }
    .action-btn ha-icon {
      --mdc-icon-size: 18px;
    }
    .action-btn.favorite-btn.active {
      color: #ff5252;
      border-color: #ff5252;
      background: rgba(255, 82, 82, 0.2);
    }

    /* Compact Filter Bar — single row, fits S23 (~360px) cleanly without wrapping */
    .filters {
      display: flex;
      flex-wrap: nowrap;
      justify-content: space-between;
      width: 100%;
      gap: 5px;
      margin-bottom: 8px;
      align-items: center;
    }
    .chip {
      flex: 1 1 auto;
      min-width: 0;
      text-align: center;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      border: 1px solid rgba(255, 255, 255, 0.16);
      background: rgba(255, 255, 255, 0.07);
      color: rgba(255, 255, 255, 0.88);
      border-radius: 999px;
      padding: 6px 6px;
      font-size: 0.72rem;
      font-weight: 500;
      cursor: pointer;
      transition: all 0.15s ease;
    }
    .chip.unwatched-chip {
      flex: 1.4 1 52px;
    }
    .filters .favorite-btn {
      flex: 0 0 30px;
      width: 30px;
      height: 30px;
    }
    @media (max-width: 420px) {
      .dialog {
        padding: 14px 12px 16px;
      }
      .filters {
        gap: 4px;
      }
      .chip {
        padding: 5px 4px;
        font-size: 0.68rem;
      }
      .filters .favorite-btn {
        flex: 0 0 28px;
        width: 28px;
        height: 28px;
      }
      .filters .favorite-btn ha-icon {
        --mdc-icon-size: 15px;
      }
    }
    .chip:active {
      transform: scale(0.94);
    }
    .chip.active {
      background: rgba(245, 200, 92, 0.2);
      border-color: rgba(245, 200, 92, 0.65);
      color: #ffe082;
      font-weight: 600;
    }
    .dropdown-row {
      display: flex;
      gap: 8px;
      margin-bottom: 10px;
    }
    .filter-select {
      flex: 1;
      min-width: 0;
      background: rgba(255, 255, 255, 0.08);
      color: var(--primary-text-color, #fff);
      border: 1px solid rgba(255, 255, 255, 0.15);
      border-radius: 999px;
      padding: 5px 11px;
      font-size: 0.78rem;
      cursor: pointer;
    }
    .filter-select option {
      background: #1c1c1e;
      color: #fff;
    }

    /* Casino Slot Machine Stage — fixed min-height so empty filter state never shrinks modal */
    .casino-stage {
      position: relative;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: flex-start;
      min-height: 446px;
      padding: 16px 12px 12px;
      margin-bottom: 14px;
      border-radius: 18px;
      overflow: hidden;
      background: radial-gradient(circle at 50% 48%, rgba(245, 200, 92, 0.09) 0%, rgba(18, 16, 14, 0.44) 76%);
      border: 1px solid rgba(212, 175, 55, 0.24);
      box-shadow: inset 0 0 24px rgba(0, 0, 0, 0.5);
      transition: border-color 0.35s ease, box-shadow 0.35s ease;
      box-sizing: border-box;
    }
    .casino-stage::before,
    .casino-stage::after {
      content: '';
      position: absolute;
      bottom: -25%;
      width: 140%;
      height: 155%;
      pointer-events: none;
      z-index: 0;
      will-change: transform, opacity;
      filter: blur(11px);
    }
    .casino-stage::before {
      left: -30%;
      transform-origin: 26% 100%;
      background: conic-gradient(
        from -12deg at 26% 100%,
        transparent 0deg,
        rgba(255, 215, 90, 0.15) 11deg,
        rgba(255, 232, 140, 0.09) 18deg,
        transparent 28deg
      );
      animation: spotlightLeft 10s ease-in-out infinite alternate;
    }
    .casino-stage::after {
      right: -30%;
      transform-origin: 74% 100%;
      background: conic-gradient(
        from -16deg at 74% 100%,
        transparent 0deg,
        rgba(245, 195, 75, 0.14) 11deg,
        rgba(255, 224, 120, 0.08) 18deg,
        transparent 28deg
      );
      animation: spotlightRight 12s ease-in-out infinite alternate;
    }
    .casino-stage > * {
      position: relative;
      z-index: 1;
    }
    @keyframes spotlightLeft {
      0% {
        transform: rotate(-4deg);
        opacity: 0.78;
      }
      50% {
        transform: rotate(20deg);
        opacity: 1;
      }
      100% {
        transform: rotate(38deg);
        opacity: 0.85;
      }
    }
    @keyframes spotlightRight {
      0% {
        transform: rotate(4deg);
        opacity: 0.85;
      }
      50% {
        transform: rotate(-20deg);
        opacity: 1;
      }
      100% {
        transform: rotate(-38deg);
        opacity: 0.78;
      }
    }
    .casino-stage.landed {
      border-color: rgba(245, 200, 92, 0.72);
      box-shadow:
        inset 0 0 24px rgba(0, 0, 0, 0.45),
        0 0 32px color-mix(in srgb, var(--cinema-halo, #f5c85c) 38%, transparent);
    }

    .marquee-lights {
      display: flex;
      gap: 10px;
      margin-bottom: 10px;
    }
    .bulb {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: rgba(245, 200, 92, 0.32);
      transition: background 0.2s, box-shadow 0.2s;
    }
    .casino-stage.spinning .bulb:nth-child(odd) {
      animation: bulbChase 0.32s ease-in-out infinite alternate;
    }
    .casino-stage.spinning .bulb:nth-child(even) {
      animation: bulbChase 0.32s ease-in-out 0.16s infinite alternate;
    }
    .casino-stage.landed .bulb {
      background: #ffd54f;
      box-shadow: 0 0 8px #ffd54f;
      animation: victoryFlash 0.34s ease-in-out 1;
    }
    @keyframes bulbChase {
      from { background: rgba(245, 200, 92, 0.22); box-shadow: none; }
      to { background: #ffd54f; box-shadow: 0 0 8px #ffd54f; }
    }
    @keyframes victoryFlash {
      0%, 100% { background: #ffd54f; box-shadow: 0 0 8px #ffd54f; transform: scale(1); }
      50% { background: #ffffff; box-shadow: 0 0 14px #fff3b0, 0 0 6px #ffffff; transform: scale(1.3); }
    }

    .reel-housing {
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 10px;
    }
    .pointer {
      color: rgba(245, 200, 92, 0.78);
      font-size: 1.15rem;
      line-height: 1;
      user-select: none;
      text-shadow: 0 0 10px rgba(245, 200, 92, 0.45);
      transition: transform 0.25s ease, color 0.25s ease;
    }
    .casino-stage.landed .pointer {
      color: #ffd54f;
      transform: scale(1.22);
    }

    .reel-wrapper {
      position: relative;
      width: 180px;
      height: 270px;
      cursor: pointer;
      transition: transform 0.1s ease;
      -webkit-tap-highlight-color: transparent;
    }
    .reel-wrapper:active {
      transform: scale(0.96);
    }
    .reel-viewport {
      position: relative;
      width: 180px;
      height: 270px;
      border-radius: 14px;
      overflow: hidden;
      background: #0b0b0e;
      border: 2px solid rgba(212, 175, 55, 0.42);
      box-shadow:
        inset 0 14px 22px rgba(0, 0, 0, 0.65),
        inset 0 -14px 22px rgba(0, 0, 0, 0.65),
        0 10px 26px rgba(0, 0, 0, 0.6);
      transition: border-color 0.3s ease, box-shadow 0.3s ease;
    }
    .casino-stage.landed .reel-viewport {
      border-color: #f5c85c;
      box-shadow:
        0 0 28px color-mix(in srgb, var(--cinema-halo, #f5c85c) 55%, transparent),
        0 12px 30px rgba(0, 0, 0, 0.7);
    }
    .reel-strip {
      display: flex;
      flex-direction: column;
      will-change: transform;
      backface-visibility: hidden;
      -webkit-backface-visibility: hidden;
    }
    .reel-slot {
      width: 180px;
      height: 270px;
      flex-shrink: 0;
    }
    .reel-slot img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }

    /* Mysterious '?' initial card */
    .mystery-card {
      width: 100%;
      height: 100%;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background:
        radial-gradient(circle at 50% 42%, rgba(245, 200, 92, 0.22) 0%, rgba(20, 18, 28, 0.96) 70%);
      position: relative;
      box-sizing: border-box;
      padding: 16px;
    }
    .mystery-card::before {
      content: '';
      position: absolute;
      inset: 10px;
      border-radius: 10px;
      border: 1px dashed rgba(245, 200, 92, 0.38);
      pointer-events: none;
    }
    .mystery-mark {
      font-size: 5.5rem;
      font-weight: 800;
      line-height: 1;
      background: linear-gradient(180deg, #fff5cc 0%, #f5c85c 55%, #b8861f 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      filter: drop-shadow(0 6px 18px rgba(245, 200, 92, 0.45));
      animation: mysteryFloat 2.4s ease-in-out infinite;
      user-select: none;
    }
    @keyframes mysteryFloat {
      0%, 100% { transform: translateY(0px) scale(1); }
      50% { transform: translateY(-6px) scale(1.05); }
    }

    .sheen {
      position: absolute;
      inset: 0;
      background: linear-gradient(
        115deg,
        transparent 25%,
        rgba(255, 244, 200, 0.45) 50%,
        transparent 75%
      );
      transform: translateX(-140%);
      pointer-events: none;
      z-index: 3;
    }
    .casino-stage.landed .sheen {
      animation: sheenSweep 0.65s ease-out forwards;
    }
    @keyframes sheenSweep {
      0% { transform: translateX(-140%); }
      100% { transform: translateX(140%); }
    }

    .sparkles {
      position: absolute;
      inset: -16px;
      pointer-events: none;
      overflow: visible;
    }
    .spark {
      position: absolute;
      left: 50%;
      top: 50%;
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--spark-color, #ffd54f);
      box-shadow: 0 0 10px var(--spark-color, #ffd54f);
      opacity: 0;
      animation: sparkBurst 0.7s cubic-bezier(0.16, 1, 0.3, 1) forwards;
    }
    @keyframes sparkBurst {
      0% { opacity: 1; transform: translate(-50%, -50%) scale(0.4); }
      70% { opacity: 1; }
      100% { opacity: 0; transform: translate(calc(-50% + var(--dx)), calc(-50% + var(--dy))) scale(1.15); }
    }

    .result-title-area {
      position: relative;
      margin-top: 8px;
      text-align: center;
      height: 70px;
      padding-bottom: 20px;
      box-sizing: border-box;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      width: 100%;
    }
    /* Vintage Brushed Satin Gold Scalloped Cinema Ticket with Perforated Stub Split */
    .jackpot-ribbon {
      position: relative;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 232px;
      height: 50px;
      padding: 0 10px;
      box-sizing: border-box;
      font-size: 0.84rem;
      font-weight: 900;
      letter-spacing: 0.8px;
      text-transform: uppercase;
      color: #362206;
      margin-bottom: 22px;
      filter: drop-shadow(0 5px 12px rgba(0, 0, 0, 0.55));
      user-select: none;
    }
    .jackpot-ribbon .ticket-bg {
      position: absolute;
      inset: 0;
      width: 100%;
      height: 100%;
      pointer-events: none;
      z-index: 0;
    }
    .jackpot-ribbon .ticket-content {
      position: relative;
      z-index: 1;
      display: grid;
      grid-template-columns: 74% 26%;
      align-items: center;
      width: 100%;
    }
    .jackpot-ribbon .ticket-main {
      text-align: center;
      padding: 0 4px 0 6px;
      text-shadow: 0 1px 0 rgba(255, 244, 200, 0.45);
      white-space: nowrap;
    }
    .jackpot-ribbon .ticket-stub {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 1px;
      text-align: center;
      padding: 0 6px 0 4px;
      font-size: 0.96rem;
      font-weight: 900;
      letter-spacing: 0.2px;
      text-shadow: 0 1px 0 rgba(255, 244, 200, 0.45);
    }
    .stub-spinner {
      display: inline-block;
      animation: stubBlink 0.55s ease-in-out infinite alternate;
    }
    @keyframes stubBlink {
      from { opacity: 0.25; }
      to { opacity: 1; }
    }
    .movie-title {
      font-size: 1.15rem;
      font-weight: 700;
      color: #ffffff;
      margin: 0;
      line-height: 1.25;
      cursor: pointer;
      text-shadow: 0 2px 8px rgba(0, 0, 0, 0.65);
      animation: revealUp 0.25s ease-out;
    }
    .movie-subtitle {
      position: absolute;
      bottom: -2px;
      left: 0;
      right: 0;
      font-size: 0.76rem;
      color: rgba(255, 255, 255, 0.68);
      margin: 0;
    }
    .ready-text {
      display: inline-block;
      margin-top: 6px;
      font-size: 1.15rem;
      font-weight: 800;
      line-height: 1.1;
      letter-spacing: 4px;
      text-transform: uppercase;
      color: #ffe8a3;
      text-shadow: 0 0 10px rgba(245, 200, 92, 0.45);
      cursor: pointer;
      user-select: none;
    }
    .spinning-text {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      margin-top: 6px;
      gap: 4px;
      font-size: 1.15rem;
      font-weight: 800;
      line-height: 1.1;
      text-transform: uppercase;
      user-select: none;
    }
    .spin-char {
      display: inline-block;
      color: rgba(245, 200, 92, 0.52);
      text-shadow: 0 0 4px rgba(245, 200, 92, 0.2);
      animation: neonChase 2.2s ease-in-out infinite;
    }
    @keyframes neonChase {
      0%, 100% {
        color: rgba(245, 200, 92, 0.52);
        text-shadow: 0 0 4px rgba(245, 200, 92, 0.2);
      }
      40% {
        color: #ffe8a3;
        text-shadow: 0 0 10px rgba(245, 200, 92, 0.55);
      }
    }
    @keyframes revealUp {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }

    .empty {
      margin: auto 0;
      text-align: center;
      padding: 40px 12px;
      color: var(--secondary-text-color, #aaa);
      font-size: 0.9rem;
    }

    /* Exact More Information Card Button Styles */
    .actions {
      display: flex;
      gap: 10px;
    }
    .spin-btn {
      flex: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 11px 16px;
      box-sizing: border-box;
      background: rgba(255, 255, 255, 0.08);
      color: #ffffff;
      border: 1px solid rgba(255, 255, 255, 0.18);
      border-radius: 24px;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      transition: all 0.2s ease;
    }
    .spin-btn ha-icon {
      --mdc-icon-size: 20px;
      color: #f5c85c;
    }
    .spin-btn:hover:not(:disabled) {
      background: rgba(245, 200, 92, 0.18);
      border-color: rgba(245, 200, 92, 0.5);
      transform: translateY(-1px);
    }
    .spin-btn:active:not(:disabled) {
      transform: scale(0.98);
    }

    .primary-play-btn {
      flex: 1;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      padding: 11px 16px;
      box-sizing: border-box;
      background: rgba(3, 169, 244, 0.15);
      color: #ffffff;
      border: 1px solid rgba(3, 169, 244, 0.35);
      border-radius: 24px;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
      backdrop-filter: blur(8px);
      -webkit-backdrop-filter: blur(8px);
      transition: all 0.2s ease;
    }
    .primary-play-btn ha-icon {
      --mdc-icon-size: 20px;
      color: #03a9f4;
      transition: color 0.2s ease;
    }
    .primary-play-btn:hover:not(:disabled) {
      background: rgba(3, 169, 244, 0.28);
      color: #ffffff;
      border-color: rgba(3, 169, 244, 0.6);
      box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35), 0 0 16px rgba(3, 169, 244, 0.3);
      transform: translateY(-1px);
    }
    .primary-play-btn:hover:not(:disabled) ha-icon {
      color: #ffffff;
    }
    .primary-play-btn:active:not(:disabled) {
      transform: scale(0.98);
    }
    .spin-btn:disabled,
    .primary-play-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
  `;
K([
  B({ type: String })
], V.prototype, "lang", 2);
K([
  f()
], V.prototype, "_open", 2);
K([
  f()
], V.prototype, "_suspended", 2);
K([
  f()
], V.prototype, "_allItems", 2);
K([
  f()
], V.prototype, "_filters", 2);
K([
  f()
], V.prototype, "_reelSlots", 2);
K([
  f()
], V.prototype, "_revealedItem", 2);
K([
  f()
], V.prototype, "_hasSpun", 2);
K([
  f()
], V.prototype, "_spinCount", 2);
K([
  f()
], V.prototype, "_poolSize", 2);
K([
  f()
], V.prototype, "_spinning", 2);
K([
  f()
], V.prototype, "_justLanded", 2);
K([
  f()
], V.prototype, "_haloColor", 2);
K([
  f()
], V.prototype, "_muted", 2);
V = K([
  ae("jellyha-roulette-modal")
], V);
let Te = null;
function Li(e) {
  (!Te || !document.body.contains(Te)) && (Te = document.createElement("jellyha-roulette-modal"), document.body.appendChild(Te)), Te.lang = e.lang || "en", Te.open(e.items, e.playTargets, {
    onDetails: e.onDetails,
    onPlay: e.onPlay
  });
}
function Ri() {
  Te?.resume();
}
var xa = Object.defineProperty, wa = Object.getOwnPropertyDescriptor, Y = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? wa(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && xa(t, i, s), s;
};
const ka = {
  eng: { name: "English", short: "ENG" },
  en: { name: "English", short: "ENG" },
  slv: { name: "Slovenian", short: "SLV" },
  sl: { name: "Slovenian", short: "SLV" },
  hrv: { name: "Croatian", short: "HRV" },
  hr: { name: "Croatian", short: "HRV" },
  srp: { name: "Serbian", short: "SRP" },
  sr: { name: "Serbian", short: "SRP" },
  bos: { name: "Bosnian", short: "BOS" },
  bs: { name: "Bosnian", short: "BOS" },
  deu: { name: "German", short: "DEU" },
  ger: { name: "German", short: "DEU" },
  de: { name: "German", short: "DEU" },
  fra: { name: "French", short: "FRA" },
  fre: { name: "French", short: "FRA" },
  fr: { name: "French", short: "FRA" },
  spa: { name: "Spanish", short: "SPA" },
  es: { name: "Spanish", short: "SPA" },
  ita: { name: "Italian", short: "ITA" },
  it: { name: "Italian", short: "ITA" },
  jpn: { name: "Japanese", short: "JPN" },
  ja: { name: "Japanese", short: "JPN" },
  kor: { name: "Korean", short: "KOR" },
  ko: { name: "Korean", short: "KOR" },
  zho: { name: "Chinese", short: "ZHO" },
  chi: { name: "Chinese", short: "ZHO" },
  zh: { name: "Chinese", short: "ZHO" },
  rus: { name: "Russian", short: "RUS" },
  ru: { name: "Russian", short: "RUS" },
  pol: { name: "Polish", short: "POL" },
  pl: { name: "Polish", short: "POL" },
  ces: { name: "Czech", short: "CES" },
  cze: { name: "Czech", short: "CES" },
  cs: { name: "Czech", short: "CES" },
  hun: { name: "Hungarian", short: "HUN" },
  hu: { name: "Hungarian", short: "HUN" },
  nld: { name: "Dutch", short: "NLD" },
  dut: { name: "Dutch", short: "NLD" },
  nl: { name: "Dutch", short: "NLD" },
  por: { name: "Portuguese", short: "POR" },
  pt: { name: "Portuguese", short: "POR" }
}, $a = /* @__PURE__ */ new Set([
  "subrip",
  "srt",
  "vtt",
  "webvtt",
  "mov_text",
  "ass",
  "ssa",
  "text",
  "ttml"
]), Sa = {
  slv: "sl",
  eng: "en",
  deu: "de",
  ger: "de",
  fre: "fr",
  fra: "fr",
  spa: "es",
  ita: "it",
  dut: "nl",
  nld: "nl",
  hrv: "hr",
  srp: "sr",
  bos: "bs",
  rus: "ru",
  pol: "pl",
  ces: "cs",
  cze: "cs",
  hun: "hu",
  jpn: "ja",
  zho: "zh",
  chi: "zh"
};
function Ca(e, t, i) {
  if (!i) return !1;
  const a = i.trim().toLowerCase();
  if (!a) return !1;
  const s = [
    /* @__PURE__ */ new Set(["sl", "slv", "slovenian", "slovenski"]),
    /* @__PURE__ */ new Set(["en", "eng", "english"]),
    /* @__PURE__ */ new Set(["de", "ger", "deu", "german", "deutsch"]),
    /* @__PURE__ */ new Set(["fr", "fre", "fra", "french", "francais", "français"]),
    /* @__PURE__ */ new Set(["es", "spa", "spanish", "espanol", "español"]),
    /* @__PURE__ */ new Set(["it", "ita", "italian", "italiano"]),
    /* @__PURE__ */ new Set(["nl", "dut", "nld", "dutch", "nederlands"]),
    /* @__PURE__ */ new Set(["hr", "hrv", "croatian", "hrvatski"]),
    /* @__PURE__ */ new Set(["sr", "srp", "serbian", "srpski"]),
    /* @__PURE__ */ new Set(["bs", "bos", "bosnian", "bosanski"]),
    /* @__PURE__ */ new Set(["ru", "rus", "russian"]),
    /* @__PURE__ */ new Set(["pl", "pol", "polish", "polski"]),
    /* @__PURE__ */ new Set(["cs", "cze", "ces", "czech"]),
    /* @__PURE__ */ new Set(["hu", "hun", "hungarian", "magyar"]),
    /* @__PURE__ */ new Set(["ja", "jpn", "japanese"]),
    /* @__PURE__ */ new Set(["zh", "zho", "chi", "chinese", "zhs", "zht"])
  ], o = (e || "").trim().toLowerCase(), r = (t || "").trim().toLowerCase();
  let n;
  for (const c of s)
    if (c.has(a)) {
      n = c;
      break;
    }
  if (n) {
    if (n.has(o) || r && Array.from(n).some((c) => r.includes(c))) return !0;
  } else if (o === a || o.startsWith(a) || r.includes(a)) return !0;
  return !1;
}
let W = class extends G {
  constructor() {
    super(...arguments), this._open = !1, this._loading = !1, this._mimeType = "video/mp4", this._playMethod = "DirectPlay", this._subtitleTracks = [], this._audioTracks = [], this._audioMenuOpen = !1, this._portalContainer = null, this._epgTickTimer = null, this._handleKeyDown = (e) => {
      if (e.key === "Escape" && this._open) {
        if (this._audioMenuOpen) {
          this._audioMenuOpen = !1, this._renderPortal(), e.stopPropagation();
          return;
        }
        this.close(), e.stopPropagation();
      }
    }, this.close = () => {
      this._open = !1, this._loading = !1, this._error = void 0, this._audioMenuOpen = !1, this._stopEpgTickTimer(), this._teardownActiveSession(), this._streamUrl = void 0, this._subtitleTracks = [], this._audioTracks = [], this._selectedAudioIndex = void 0, this._item = void 0, this._liveTvChannel = void 0, this._renderPortal();
    };
  }
  connectedCallback() {
    super.connectedCallback(), window.addEventListener("keydown", this._handleKeyDown);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), window.removeEventListener("keydown", this._handleKeyDown), this.close(), this._destroyPortal();
  }
  async play(e) {
    this._teardownActiveSession(), this._lastParams = e, this.hass = e.hass, this._item = e.item, this._liveTvChannel = e.liveTvChannel, this._open = !0, this._loading = !0, this._error = void 0, this._streamUrl = void 0, this._subtitleTracks = [], this._audioTracks = [], this._selectedAudioIndex = void 0, this._audioMenuOpen = !1, this._mimeType = e.item.type === "Audio" ? "audio/mp4" : "video/mp4", this._stopEpgTickTimer(), this._liveTvChannel && (this._epgTickTimer = globalThis.setInterval(() => {
      this._open && this._liveTvChannel && this._renderPortal();
    }, 3e4)), this._ensurePortal(), this._renderPortal();
    try {
      let t = e.item, i = e.configEntryId || t.config_entry_id || t.entry_id;
      if (!i && e.serverEntityId && e.hass.states[e.serverEntityId] && (i = e.hass.states[e.serverEntityId]?.attributes?.config_entry_id), !i) {
        const o = Object.values(e.hass.states).find(
          (r) => r?.entity_id?.startsWith("sensor.jellyha") && r?.attributes?.config_entry_id
        );
        o && (i = o.attributes?.config_entry_id);
      }
      if (t.type === "Series" || t.type === "Season")
        try {
          const o = await e.hass.callWS({
            type: "jellyha/get_next_up",
            series_id: t.id,
            ...i ? { config_entry_id: i } : {},
            ...e.serverEntityId ? { server_entity_id: e.serverEntityId } : {}
          });
          o?.item && (t = o.item, this._item = t);
        } catch (o) {
          console.debug("JellyHA: Could not resolve next up episode for series", o);
        }
      if (t.type !== "Audio" && (!t.media_streams || t.media_streams.length === 0))
        try {
          const o = await e.hass.callWS({
            type: "jellyha/get_item",
            item_id: t.id,
            ...i ? { config_entry_id: i } : {},
            ...e.serverEntityId ? { server_entity_id: e.serverEntityId } : {}
          });
          o?.item?.media_streams && (t = { ...t, media_streams: o.item.media_streams }, this._item = t);
        } catch (o) {
          console.debug("JellyHA: Could not fetch detailed media_streams for item", o);
        }
      this._audioTracks = this._resolveAudioTracks(t);
      const a = this._audioTracks.find((o) => o.isDefault) || this._audioTracks[0];
      this._selectedAudioIndex = a?.index;
      const s = await this._resolveStream({ ...e, item: t });
      if (!this._open) {
        this._teardownActiveSession();
        return;
      }
      if (this._streamUrl = s.url, this._mimeType = s.mimeType, i) {
        const o = this._resolveSubtitles(t, i, e);
        this._subtitleTracks = await Promise.all(
          o.map(async (r) => {
            try {
              const n = await e.hass.callWS({
                type: "auth/sign_path",
                path: r.url,
                expires: 86400
              });
              if (n?.path)
                return { ...r, url: n.path };
            } catch (n) {
              console.warn("JellyHA: Failed to sign subtitle path", r.url, n);
            }
            return r;
          })
        );
      } else
        this._subtitleTracks = [];
      this._loading = !1, this._renderPortal(), this._attachVideoMedia(), this._activateDefaultSubtitle();
    } catch (t) {
      if (console.error("JellyHA: Failed to resolve media stream for browser playback", t), !this._open) return;
      this._loading = !1, this._error = t?.message || "Failed to resolve media stream", this._renderPortal();
    }
  }
  _resolveAudioTracks(e) {
    if (e.type === "Audio") return [];
    const t = (e.media_streams || []).filter(
      (a) => a.Type?.toLowerCase() === "audio"
    );
    if (!t || t.length === 0) return [];
    const i = t.find((a) => a.IsDefault) || t[0];
    return t.map((a, s) => {
      const o = (a.Language || "").trim().toLowerCase(), r = ka[o], n = r ? r.name : a.Title || a.DisplayTitle || (o && o !== "und" ? o.toUpperCase() : `Track ${s + 1}`), c = r ? r.short : o && o !== "und" ? o.slice(0, 3).toUpperCase() : `TR${s + 1}`;
      let h = "";
      a.Channels === 6 ? h = "5.1" : a.Channels === 8 ? h = "7.1" : a.Channels === 2 ? h = "Stereo" : a.Channels === 1 ? h = "Mono" : a.Channels && (h = `${a.Channels} ch`);
      const u = a.Codec ? a.Codec.toUpperCase() : "", _ = [h, u].filter(Boolean).join(" • ");
      return {
        index: a.Index,
        label: n,
        shortLang: c,
        details: _,
        isDefault: i ? a.Index === i.Index : s === 0
      };
    });
  }
  async _selectAudioTrack(e) {
    if (this._audioMenuOpen = !1, e === this._selectedAudioIndex || !this._item) {
      this._renderPortal();
      return;
    }
    if (this._selectedAudioIndex = e, this._hlsInstance && Array.isArray(this._hlsInstance.audioTracks) && this._hlsInstance.audioTracks.length > 1) {
      const s = this._hlsInstance.audioTracks.findIndex((o) => o.id === e);
      if (s !== -1) {
        this._hlsInstance.audioTrack = s, this._renderPortal();
        return;
      }
    }
    const t = this._portalContainer?.querySelector("video"), i = t && t.currentTime || 0, a = t ? t.paused : !1;
    this._stopServerSession();
    try {
      const s = this._lastParams || { hass: this.hass, item: this._item }, o = await this._resolveStream({
        ...s,
        hass: this.hass,
        item: this._item,
        audioStreamIndex: e
      });
      if (!this._open) {
        this._teardownActiveSession();
        return;
      }
      this._streamUrl = o.url, this._mimeType = o.mimeType, this._renderPortal(), await this._attachVideoMedia(i, a), this._activateDefaultSubtitle();
    } catch (s) {
      console.error("JellyHA: Failed to switch audio track", s), this._renderPortal();
    }
  }
  _resolveSubtitles(e, t, i) {
    if (e.type === "Audio") return [];
    const a = (e.media_streams || []).filter(
      (h) => h.Type === "Subtitle" && (h.IsExternal || !h.Codec || $a.has(h.Codec.toLowerCase()))
    );
    if (!a || a.length === 0) return [];
    const s = (i.subtitleMode || "auto").toLowerCase(), o = (i.subtitleLanguage || "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
    let r = -1;
    const n = (h, u = !1) => {
      const _ = a.filter((g) => u && !g.IsForced ? !1 : Ca(g.Language, g.DisplayTitle || g.Title, h));
      return _.length === 0 ? void 0 : _.find((g) => {
        const b = (g.DisplayTitle || g.Title || "").toLowerCase();
        return !g.IsHearingImpaired && !b.includes("sdh") && !b.includes("hearing impaired");
      }) || _[0];
    };
    if (s === "none")
      r = -1;
    else if (s === "forced_only") {
      for (const h of o) {
        const u = n(h, !0);
        if (u) {
          r = u.Index;
          break;
        }
      }
      if (r === -1) {
        const h = a.find((u) => u.IsForced);
        h && (r = h.Index);
      }
    } else {
      for (const h of o) {
        const u = n(h);
        if (u) {
          r = u.Index;
          break;
        }
      }
      if (r === -1 && s === "auto") {
        const h = (i.hass?.language || "").split("-")[0].toLowerCase();
        if (h) {
          const u = n(h);
          u && (r = u.Index);
        }
      }
      if (r === -1 && s === "auto") {
        const h = a.find((u) => u.IsDefault);
        h && (r = h.Index);
      }
    }
    const c = e.media_source_id || e.MediaSources?.[0]?.Id || e.id;
    return a.map((h) => {
      const u = (h.Language || "en").trim().toLowerCase(), _ = u.length === 3 && Sa[u] || u, m = h.DisplayTitle || h.Title || (_ ? _.toUpperCase() : `Subtitle ${h.Index}`), g = `/api/jellyha/subtitles/${t}/${e.id}/${h.Index}/stream.vtt?media_source_id=${encodeURIComponent(c)}`;
      return {
        index: h.Index,
        label: m,
        lang: _,
        url: g,
        isDefault: h.Index === r
      };
    });
  }
  _setupTextTrackListener(e) {
    if (e._hasJellyHaTrackListener || !e.textTracks) return;
    e._hasJellyHaTrackListener = !0;
    let t = !1;
    e.textTracks.addEventListener("change", () => {
      if (!t) {
        t = !0;
        try {
          let i = 0;
          for (let a = 0; a < e.textTracks.length; a++) {
            const s = e.textTracks[a];
            s.mode === "showing" && (i++, i > 1 && (s.mode = "disabled"));
          }
        } finally {
          t = !1;
        }
      }
    });
  }
  _activateDefaultSubtitle() {
    if (!this._portalContainer || !this._subtitleTracks || this._subtitleTracks.length === 0) return;
    const e = this._subtitleTracks.find((t) => t.isDefault);
    requestAnimationFrame(() => {
      const t = this._portalContainer?.querySelector("video");
      if (!t || !t.textTracks) return;
      this._setupTextTrackListener(t);
      const i = e ? `jellyha-track-${e.index}` : null;
      let a = !1;
      for (let s = 0; s < t.textTracks.length; s++) {
        const o = t.textTracks[s];
        !!(i && (o.id ? o.id === i : o.label === e?.label)) && !a ? (o.mode = "showing", a = !0) : o.mode = "disabled";
      }
    });
  }
  _stopServerSession() {
    if (this._hlsInstance) {
      try {
        this._hlsInstance.destroy();
      } catch (e) {
        console.debug("JellyHA: Error destroying HLS instance", e);
      }
      this._hlsInstance = void 0;
    }
    if (this._hlsToken || this._playSessionId) {
      const e = this._hlsToken, t = this._playSessionId;
      try {
        const i = this.hass?.callWS({
          type: "jellyha/stop_playback",
          ...e ? { token: e } : {},
          ...t ? { play_session_id: t } : {}
        });
        i && typeof i.catch == "function" && i.catch((a) => console.debug("JellyHA: Error terminating playback session", a));
      } catch (i) {
        console.debug("JellyHA: Error terminating playback session", i);
      }
      this._hlsToken = void 0, this._playSessionId = void 0;
    }
    this._playMethod = "DirectPlay";
  }
  _teardownActiveSession() {
    if (this._stopServerSession(), this._portalContainer) {
      const e = this._portalContainer.querySelector("video");
      e && (e.pause(), e.src = "", e.load());
      const t = this._portalContainer.querySelector("audio");
      t && (t.pause(), t.src = "", t.load());
    }
  }
  _stopEpgTickTimer() {
    this._epgTickTimer !== null && (globalThis.clearInterval(this._epgTickTimer), this._epgTickTimer = null);
  }
  async _attachVideoMedia(e = 0, t = !1) {
    if (!this._portalContainer || !this._streamUrl || this._item?.type === "Audio") return;
    const i = this._portalContainer.querySelector("video");
    if (!i) return;
    if (this._streamUrl.includes(".m3u8") || this._mimeType === "application/x-mpegURL" || this._mimeType === "application/vnd.apple.mpegurl") {
      if (typeof i.canPlayType == "function" && i.canPlayType("application/vnd.apple.mpegurl")) {
        i.src = this._streamUrl, e > 0 && typeof i.addEventListener == "function" && i.addEventListener(
          "loadedmetadata",
          () => {
            try {
              i.currentTime = e;
            } catch (s) {
              console.debug("JellyHA: Could not seek native HLS stream", s);
            }
            t || i.play().catch(() => {
            });
          },
          { once: !0 }
        );
        return;
      }
      try {
        const s = await import("./hls-CQPhPtwP.js"), o = s.default || s;
        if (o.isSupported()) {
          this._hlsInstance && this._hlsInstance.destroy();
          const r = new o({
            enableWorker: !0,
            lowLatencyMode: !0,
            ...e > 0 ? { startPosition: e } : {}
          });
          this._hlsInstance = r, r.loadSource(this._streamUrl), r.attachMedia(i), r.on(o.Events.MANIFEST_PARSED, () => {
            if (e > 0)
              try {
                i.currentTime = e;
              } catch (c) {
                console.debug("JellyHA: Could not seek HLS stream on manifest parsed", c);
              }
            t || i.play().catch(() => {
            }), this._activateDefaultSubtitle();
          });
          let n = 0;
          r.on(o.Events.ERROR, (c, h) => {
            if (h.fatal)
              switch (console.error("JellyHA: Hls fatal error", h), h.type) {
                case o.ErrorTypes.NETWORK_ERROR:
                  if (n += 1, n <= 2)
                    r.startLoad();
                  else {
                    r.destroy();
                    const u = h?.response?.code;
                    this._error = u ? `Stream unavailable (HTTP ${u})` : "Stream unavailable — Jellyfin failed to open this channel", this._renderPortal();
                  }
                  break;
                case o.ErrorTypes.MEDIA_ERROR:
                  r.recoverMediaError();
                  break;
                default:
                  r.destroy(), this._error = "Playback failed", this._renderPortal();
                  break;
              }
          });
        } else
          i.src = this._streamUrl;
      } catch (s) {
        console.error("JellyHA: Error loading hls.js", s), i.src = this._streamUrl;
      }
    } else e > 0 && (i.src = this._streamUrl, typeof i.addEventListener == "function" && i.addEventListener(
      "loadedmetadata",
      () => {
        try {
          i.currentTime = e;
        } catch (s) {
          console.debug("JellyHA: Could not seek direct stream", s);
        }
        t || i.play().catch(() => {
        });
      },
      { once: !0 }
    ));
  }
  async _resolveStream(e) {
    const t = e.item, i = e.hass;
    let a = e.configEntryId || t.config_entry_id || t.entry_id;
    if (!a && e.serverEntityId && i.states[e.serverEntityId] && (a = i.states[e.serverEntityId]?.attributes?.config_entry_id), !a) {
      const r = Object.values(i.states).find(
        (n) => n?.entity_id?.startsWith("sensor.jellyha") && n?.attributes?.config_entry_id
      );
      r && (a = r.attributes?.config_entry_id);
    }
    let s, o = t.type === "Audio" ? "audio/mp4" : "video/mp4";
    try {
      const r = await i.callWS({
        type: "jellyha/resolve_playback",
        item_id: t.id,
        ...a ? { config_entry_id: a } : {},
        ...e.serverEntityId ? { server_entity_id: e.serverEntityId } : {},
        ...e.audioStreamIndex !== void 0 ? { audio_stream_index: e.audioStreamIndex } : {}
      });
      if (r?.url)
        return this._playMethod = r.play_method || "DirectPlay", this._playSessionId = r.play_session_id, this._hlsToken = r.token, { url: r.url, mimeType: r.mime_type || o };
    } catch (r) {
      console.warn("JellyHA: WebSocket jellyha/resolve_playback failed, falling back", r);
    }
    if (a) {
      let r = "video";
      t.type === "Movie" ? r = "movie" : t.type === "Episode" ? r = "episode" : t.type === "Series" ? r = "series" : t.type === "Season" ? r = "season" : t.type === "Audio" && (r = "track");
      const n = `media-source://jellyha/${a}/${r}/${t.id}`;
      try {
        const c = await i.callWS({
          type: "media_source/resolve_media",
          media_content_id: n
        });
        c?.url && (s = c.url, c.mime_type && (o = c.mime_type), this._playMethod = "DirectPlay");
      } catch (c) {
        console.warn("JellyHA: WebSocket media_source/resolve_media failed, trying direct proxy route", c);
      }
    }
    if (!s && a) {
      const r = t.type === "Audio" ? "Audio" : "Videos";
      s = `/api/jellyha/stream/${a}/${t.id}?media_type=${r}`, this._playMethod = "DirectPlay";
    }
    if (!s)
      throw new Error("Unable to determine Jellyfin media stream endpoint.");
    return { url: s, mimeType: o };
  }
  _ensurePortal() {
    this._portalContainer || (this._portalContainer = document.createElement("div"), this._portalContainer.id = "jellyha-browser-player-portal", document.body.appendChild(this._portalContainer));
  }
  _destroyPortal() {
    this._portalContainer && (this._portalContainer.remove(), this._portalContainer = null);
  }
  _getPortalStyles() {
    return l`
        <style>
            .jellyha-player-scrim {
                position: fixed;
                inset: 0;
                z-index: 100000;
                background: rgba(0, 0, 0, 0.45);
                backdrop-filter: blur(3px);
                -webkit-backdrop-filter: blur(3px);
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 16px;
                box-sizing: border-box;
                animation: jellyhaFadeIn 0.2s ease-out;
            }

            @keyframes jellyhaFadeIn {
                from { opacity: 0; }
                to { opacity: 1; }
            }

            @keyframes jellyhaScaleIn {
                from { transform: scale(0.96); opacity: 0; }
                to { transform: scale(1); opacity: 1; }
            }

            .jellyha-player-surface {
                position: relative;
                display: flex;
                flex-direction: column;
                background: #14161f;
                color: #ffffff;
                box-sizing: border-box;
                border-radius: 20px;
                border: var(--ha-card-border, var(--ha-card-border-width, 1px) solid var(--ha-card-border-color, var(--divider-color, rgba(255, 255, 255, 0.14))));
                box-shadow: 0 24px 72px rgba(0, 0, 0, 0.85);
                width: min(960px, 95vw);
                max-height: min(92vh, 880px);
                overflow: hidden;
                animation: jellyhaScaleIn 0.22s cubic-bezier(0.16, 1, 0.3, 1);
            }

            .jellyha-player-header {
                position: relative;
                z-index: 30;
                display: flex;
                align-items: center;
                justify-content: space-between;
                padding: 14px 20px;
                background: rgba(255, 255, 255, 0.03);
                border-bottom: 1px solid rgba(255, 255, 255, 0.08);
                gap: 12px;
            }

            .jellyha-player-title-wrap {
                display: flex;
                flex-direction: column;
                min-width: 0;
            }

            .jellyha-player-subtitle {
                font-size: 0.78rem;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.04em;
                color: #03a9f4;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-title {
                font-size: 1.05rem;
                font-weight: 700;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-header-actions {
                display: flex;
                align-items: center;
                gap: 10px;
                flex-shrink: 0;
            }

            .jellyha-player-audio-selector {
                position: relative;
                display: flex;
                align-items: center;
            }

            .jellyha-player-audio-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 17px;
                height: 34px;
                padding: 0 12px;
                display: flex;
                align-items: center;
                gap: 6px;
                cursor: pointer;
                color: #ffffff;
                font-size: 0.8rem;
                font-weight: 600;
                letter-spacing: 0.03em;
                transition: all 0.2s ease;
            }

            .jellyha-player-audio-btn:hover:not(:disabled),
            .jellyha-player-audio-btn.active {
                background: rgba(3, 169, 244, 0.22);
                border-color: rgba(3, 169, 244, 0.65);
            }

            .jellyha-player-audio-btn:disabled {
                cursor: default;
                opacity: 0.85;
            }

            .jellyha-audio-chevron {
                transition: transform 0.2s ease;
            }

            .jellyha-player-audio-btn.active .jellyha-audio-chevron {
                transform: rotate(180deg);
            }

            .jellyha-player-audio-menu {
                position: absolute;
                top: calc(100% + 8px);
                right: 0;
                z-index: 50;
                background: #202124;
                border: 1px solid rgba(255, 255, 255, 0.15);
                border-radius: 12px;
                box-shadow: 0 12px 32px rgba(0, 0, 0, 0.75);
                padding: 6px 0;
                min-width: 220px;
                max-height: 260px;
                overflow-y: auto;
                display: flex;
                flex-direction: column;
            }

            .jellyha-audio-menu-header {
                font-size: 0.7rem;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.06em;
                color: rgba(255, 255, 255, 0.55);
                padding: 6px 14px 8px;
                border-bottom: 1px solid rgba(255, 255, 255, 0.08);
                margin-bottom: 4px;
            }

            .jellyha-audio-menu-item {
                background: transparent;
                border: none;
                width: 100%;
                text-align: left;
                padding: 8px 14px;
                display: flex;
                align-items: center;
                gap: 10px;
                cursor: pointer;
                color: #ffffff;
                transition: background 0.15s ease;
            }

            .jellyha-audio-menu-item:hover {
                background: rgba(255, 255, 255, 0.08);
            }

            .jellyha-audio-menu-item.selected {
                color: #03a9f4;
                background: rgba(3, 169, 244, 0.12);
            }

            .jellyha-audio-item-icon {
                flex-shrink: 0;
                opacity: 0.85;
            }

            .jellyha-audio-menu-item.selected .jellyha-audio-item-icon {
                color: #03a9f4;
                opacity: 1;
            }

            .jellyha-audio-item-info {
                display: flex;
                flex-direction: column;
                min-width: 0;
            }

            .jellyha-audio-item-title {
                font-size: 0.88rem;
                font-weight: 600;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-audio-item-details {
                font-size: 0.73rem;
                color: rgba(255, 255, 255, 0.6);
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-player-close-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 50%;
                width: 34px;
                height: 34px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                color: #ffffff;
                transition: all 0.2s ease;
                padding: 0;
                flex-shrink: 0;
            }

            .jellyha-player-close-btn:hover {
                background: rgba(255, 255, 255, 0.2);
                transform: scale(1.06);
            }

            .jellyha-player-content {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 0;
                background: #000000;
                min-height: 240px;
            }

            .jellyha-player-video {
                width: 100%;
                max-height: min(78vh, 640px);
                aspect-ratio: 16/9;
                background: #000000;
                outline: none;
                display: block;
            }

            .jellyha-player-audio-wrap {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 32px 24px;
                width: 100%;
                box-sizing: border-box;
                gap: 20px;
                background: linear-gradient(180deg, #181b28 0%, #10121a 100%);
            }

            .jellyha-player-audio-poster {
                width: 140px;
                height: 140px;
                border-radius: 16px;
                object-fit: cover;
                box-shadow: 0 12px 32px rgba(0, 0, 0, 0.6);
            }

            .jellyha-player-audio {
                width: min(500px, 90%);
                outline: none;
            }

            .jellyha-player-loading,
            .jellyha-player-error {
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                padding: 48px 24px;
                gap: 16px;
                color: rgba(255, 255, 255, 0.85);
                text-align: center;
            }

            .jellyha-spinner {
                width: 36px;
                height: 36px;
                border: 3px solid rgba(255, 255, 255, 0.15);
                border-top-color: #03a9f4;
                border-radius: 50%;
                animation: jellyhaSpin 0.8s linear infinite;
            }

            @keyframes jellyhaSpin {
                to { transform: rotate(360deg); }
            }

            .jellyha-epg-footer {
                padding: 12px 20px 14px;
                background: rgba(255, 255, 255, 0.03);
                border-top: 1px solid rgba(255, 255, 255, 0.08);
                display: flex;
                flex-direction: column;
                gap: 8px;
            }

            .jellyha-epg-now-row {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
                flex-wrap: wrap;
            }

            .jellyha-epg-now-left {
                display: flex;
                align-items: center;
                gap: 8px;
                min-width: 0;
                flex: 1;
            }

            .jellyha-epg-live-pill {
                display: inline-flex;
                align-items: center;
                gap: 5px;
                font-size: 0.68rem;
                font-weight: 700;
                letter-spacing: 0.06em;
                padding: 2px 7px;
                border-radius: 999px;
                background: rgba(229, 57, 53, 0.22);
                color: #ff6b6b;
                border: 1px solid rgba(229, 57, 53, 0.4);
                flex-shrink: 0;
            }

            .jellyha-epg-live-dot {
                width: 6px;
                height: 6px;
                border-radius: 50%;
                background: #ff5252;
                box-shadow: 0 0 6px #ff5252;
            }

            .jellyha-epg-now-title {
                font-size: 0.92rem;
                font-weight: 600;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }

            .jellyha-epg-time-range {
                font-size: 0.78rem;
                color: rgba(255, 255, 255, 0.65);
                white-space: nowrap;
                flex-shrink: 0;
            }

            .jellyha-epg-progress-row {
                display: flex;
                align-items: center;
                gap: 10px;
            }

            .jellyha-epg-progress-track {
                flex: 1;
                height: 5px;
                border-radius: 999px;
                background: rgba(255, 255, 255, 0.14);
                overflow: hidden;
            }

            .jellyha-epg-progress-fill {
                height: 100%;
                border-radius: 999px;
                background: linear-gradient(90deg, #03a9f4, #29b6f6);
                transition: width 0.3s ease;
            }

            .jellyha-epg-remaining {
                font-size: 0.74rem;
                font-weight: 600;
                color: rgba(255, 255, 255, 0.7);
                white-space: nowrap;
            }

            .jellyha-epg-overview {
                font-size: 0.8rem;
                line-height: 1.38;
                color: rgba(255, 255, 255, 0.68);
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                overflow: hidden;
            }

            .jellyha-epg-timeline {
                display: flex;
                align-items: center;
                gap: 8px;
                overflow-x: auto;
                padding-top: 2px;
                scrollbar-width: none;
            }

            .jellyha-epg-timeline::-webkit-scrollbar {
                display: none;
            }

            .jellyha-epg-upnext-label {
                font-size: 0.7rem;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.05em;
                color: rgba(255, 255, 255, 0.5);
                flex-shrink: 0;
            }

            .jellyha-epg-slot {
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 4px 10px;
                border-radius: 999px;
                background: rgba(255, 255, 255, 0.07);
                border: 1px solid rgba(255, 255, 255, 0.1);
                font-size: 0.76rem;
                color: rgba(255, 255, 255, 0.88);
                white-space: nowrap;
                flex-shrink: 0;
            }

            .jellyha-epg-slot-time {
                font-weight: 700;
                color: #4fc3f7;
            }
        </style>
        `;
  }
  _renderPortal() {
    if (!this._portalContainer) return;
    if (!this._open) {
      Ie(l``, this._portalContainer);
      return;
    }
    const e = this._item, t = e?.type === "Audio";
    let i = "", a = e?.name || "Playing Media";
    this._liveTvChannel ? (i = `LIVE · ${this._liveTvChannel.number ? `#${this._liveTvChannel.number} · ` : ""}${this._liveTvChannel.name}`, a = this._liveTvChannel.current_program?.name || this._liveTvChannel.name) : e?.type === "Episode" ? (i = e.series_name || "", a = `${e.season != null && e.episode != null ? `S${e.season}:E${e.episode} • ` : ""}${e.name || "Episode"}`) : e?.type === "Movie" && e?.year ? i = `${e.year}` : t && e?.artist_name && (i = e.artist_name);
    const s = this._audioTracks.find((r) => r.index === this._selectedAudioIndex) || this._audioTracks[0], o = l`
            ${this._getPortalStyles()}
            <div class="jellyha-player-scrim" @click=${this.close}>
                <div
                    class="jellyha-player-surface"
                    @click=${(r) => {
      r.stopPropagation(), this._audioMenuOpen && (this._audioMenuOpen = !1, this._renderPortal());
    }}
                >
                    <div class="jellyha-player-header">
                        <div class="jellyha-player-title-wrap">
                            ${i ? l`<span class="jellyha-player-subtitle">${i}</span>` : p}
                            <span class="jellyha-player-title" title="${a}">${a}</span>
                        </div>
                        <div class="jellyha-player-header-actions">
                            ${!this._loading && !this._error && !t && this._audioTracks.length > 0 ? l`
                                <div class="jellyha-player-audio-selector">
                                    <button
                                        class="jellyha-player-audio-btn ${this._audioMenuOpen ? "active" : ""}"
                                        @click=${(r) => {
      r.stopPropagation(), this._audioTracks.length > 1 && (this._audioMenuOpen = !this._audioMenuOpen, this._renderPortal());
    }}
                                        aria-label="Audio track"
                                        title="${s ? `${s.label}${s.details ? ` (${s.details})` : ""}` : "Audio track"}"
                                        ?disabled=${this._audioTracks.length <= 1}
                                    >
                                        <ha-icon icon="mdi:headphones" style="--mdc-icon-size: 18px;"></ha-icon>
                                        <span>${s?.shortLang || "AUD"}</span>
                                        ${this._audioTracks.length > 1 ? l`
                                            <ha-icon icon="mdi:chevron-down" class="jellyha-audio-chevron" style="--mdc-icon-size: 16px;"></ha-icon>
                                        ` : p}
                                    </button>
                                    ${this._audioMenuOpen && this._audioTracks.length > 1 ? l`
                                        <div class="jellyha-player-audio-menu" @click=${(r) => r.stopPropagation()}>
                                            <div class="jellyha-audio-menu-header">Audio Track</div>
                                            ${this._audioTracks.map((r) => {
      const n = r.index === this._selectedAudioIndex;
      return l`
                                                    <button
                                                        class="jellyha-audio-menu-item ${n ? "selected" : ""}"
                                                        @click=${() => this._selectAudioTrack(r.index)}
                                                    >
                                                        <ha-icon
                                                            icon="${n ? "mdi:check" : "mdi:volume-high"}"
                                                            class="jellyha-audio-item-icon"
                                                            style="--mdc-icon-size: 18px;"
                                                        ></ha-icon>
                                                        <div class="jellyha-audio-item-info">
                                                            <span class="jellyha-audio-item-title">${r.label}</span>
                                                            ${r.details ? l`<span class="jellyha-audio-item-details">${r.details}</span>` : p}
                                                        </div>
                                                    </button>
                                                `;
    })}
                                        </div>
                                    ` : p}
                                </div>
                            ` : p}
                            <button class="jellyha-player-close-btn" @click=${this.close} aria-label="Close" title="Close">
                                <ha-icon icon="mdi:close"></ha-icon>
                            </button>
                        </div>
                    </div>

                    <div class="jellyha-player-content">
                        ${this._loading ? l`
                            <div class="jellyha-player-loading">
                                <div class="jellyha-spinner"></div>
                                <span>Loading stream...</span>
                            </div>
                        ` : this._error ? l`
                            <div class="jellyha-player-error">
                                <ha-icon icon="mdi:alert-circle-outline" style="--mdc-icon-size: 40px; color: #ff5252;"></ha-icon>
                                <span>${this._error}</span>
                            </div>
                        ` : t ? l`
                            <div class="jellyha-player-audio-wrap">
                                ${e?.poster_url ? l`
                                    <img class="jellyha-player-audio-poster" src="${e.poster_url}" alt="" />
                                ` : p}
                                <audio class="jellyha-player-audio" controls autoplay>
                                    <source src="${this._streamUrl}" type="${this._mimeType}">
                                    Audio format not supported.
                                </audio>
                            </div>
                        ` : l`
                            <video class="jellyha-player-video" controls autoplay playsinline crossorigin="anonymous" @loadedmetadata=${() => this._activateDefaultSubtitle()}>
                                ${!this._streamUrl?.includes(".m3u8") && this._mimeType !== "application/x-mpegURL" && this._mimeType !== "application/vnd.apple.mpegurl" ? l`
                                    <source src="${this._streamUrl}" type="${this._mimeType}">
                                ` : p}
                                ${this._subtitleTracks.map((r) => l`
                                    <track
                                        id="jellyha-track-${r.index}"
                                        kind="subtitles"
                                        label="${r.label}"
                                        srclang="${r.lang}"
                                        src="${r.url}"
                                    >
                                `)}
                                Video format not supported.
                            </video>
                        `}
                    </div>
                    ${this._renderLiveTvEpgFooter()}
                </div>
            </div>
        `;
    Ie(o, this._portalContainer);
  }
  _formatEpgTime(e) {
    if (!e) return "";
    const t = Date.parse(e);
    if (!Number.isFinite(t)) return "";
    const i = this.hass?.locale?.language || this.hass?.language;
    try {
      return new Date(t).toLocaleTimeString(i || void 0, {
        hour: "2-digit",
        minute: "2-digit"
      });
    } catch {
      return "";
    }
  }
  _renderLiveTvEpgFooter() {
    const e = this._liveTvChannel;
    if (!e) return p;
    const t = e.current_program, i = Array.isArray(e.upcoming) && e.upcoming.length > 0 ? e.upcoming : e.next_program ? [e.next_program] : [];
    if (!t && i.length === 0) return p;
    let a = null, s = null;
    if (t?.start_date && t?.end_date) {
      const n = Date.parse(t.start_date), c = Date.parse(t.end_date), h = Date.now();
      if (Number.isFinite(n) && Number.isFinite(c) && c > n) {
        const u = c - n, _ = Math.max(0, Math.min(u, h - n));
        a = Math.round(_ / u * 100), s = Math.max(0, Math.ceil((c - h) / 6e4));
      }
    }
    const o = this._formatEpgTime(t?.start_date), r = this._formatEpgTime(t?.end_date);
    return l`
            <div class="jellyha-epg-footer">
                ${t ? l`
                        <div class="jellyha-epg-now-row">
                            <div class="jellyha-epg-now-left">
                                <span class="jellyha-epg-live-pill">
                                    <span class="jellyha-epg-live-dot"></span>
                                    ON NOW
                                </span>
                                <span class="jellyha-epg-now-title">${t.name}</span>
                            </div>
                            ${o && r ? l`<span class="jellyha-epg-time-range">${o} – ${r}</span>` : p}
                        </div>
                        ${a !== null ? l`
                                <div class="jellyha-epg-progress-row">
                                    <div class="jellyha-epg-progress-track">
                                        <div
                                            class="jellyha-epg-progress-fill"
                                            style="width: ${a}%"
                                        ></div>
                                    </div>
                                    <span class="jellyha-epg-remaining">${s}m left</span>
                                </div>
                            ` : p}
                        ${t.overview ? l`<div class="jellyha-epg-overview">${t.overview}</div>` : p}
                    ` : p}

                ${i.length > 0 ? l`
                        <div class="jellyha-epg-timeline">
                            <span class="jellyha-epg-upnext-label">Up Next</span>
                            ${i.slice(0, 3).map((n) => {
      const c = this._formatEpgTime(n.start_date);
      return l`
                                    <span class="jellyha-epg-slot">
                                        ${c ? l`<span class="jellyha-epg-slot-time">${c}</span>` : p}
                                        <span>${n.name}</span>
                                    </span>
                                `;
    })}
                        </div>
                    ` : p}
            </div>
        `;
  }
  render() {
    return p;
  }
};
Y([
  B({ attribute: !1 })
], W.prototype, "hass", 2);
Y([
  f()
], W.prototype, "_open", 2);
Y([
  f()
], W.prototype, "_loading", 2);
Y([
  f()
], W.prototype, "_error", 2);
Y([
  f()
], W.prototype, "_streamUrl", 2);
Y([
  f()
], W.prototype, "_mimeType", 2);
Y([
  f()
], W.prototype, "_playMethod", 2);
Y([
  f()
], W.prototype, "_playSessionId", 2);
Y([
  f()
], W.prototype, "_hlsToken", 2);
Y([
  f()
], W.prototype, "_item", 2);
Y([
  f()
], W.prototype, "_subtitleTracks", 2);
Y([
  f()
], W.prototype, "_audioTracks", 2);
Y([
  f()
], W.prototype, "_selectedAudioIndex", 2);
Y([
  f()
], W.prototype, "_audioMenuOpen", 2);
Y([
  f()
], W.prototype, "_liveTvChannel", 2);
W = Y([
  ae("jellyha-browser-player")
], W);
let at = null;
async function Zt(e) {
  (!at || !document.body.contains(at)) && (at = document.createElement("jellyha-browser-player"), document.body.appendChild(at)), await at.play(e);
}
const Oi = re`
  .list-metadata {
    display: flex !important;
    flex-direction: column !important;
    align-items: flex-start !important;
    gap: 3px;
    margin: 1px 0 2px 0 !important;
  }

  .idle-meta-row,
  .meta-line.idle-meta-row,
  .list-meta-row,
  .list-meta-pills {
    display: flex !important;
    flex-direction: row !important;
    align-items: center !important;
    flex-wrap: wrap !important;
    gap: 6px 8px;
    font-size: 12px;
    color: #ffffff;
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
    margin: 0 !important;
    line-height: 1;
  }

  .list-meta-row {
    gap: 2px 6px !important;
  }

  .meta-line.idle-meta-row .media-type-badge.inline-badge,
  .idle-meta-row .media-type-badge.inline-badge,
  .list-metadata .media-type-badge.inline-badge,
  .media-type-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    letter-spacing: 0.3px;
    text-transform: uppercase;
    padding: 1.5px 8px 0.5px 8px;
    line-height: 1;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .new-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    letter-spacing: 0.3px;
    text-transform: uppercase;
    padding: 1.5px 8px 0.5px 8px;
    line-height: 1;
    background: #009ac7;
    color: #fff;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .status-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    line-height: 1;
    padding: 0 6px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .status-badge.inline-badge ha-icon {
    --mdc-icon-size: 14px;
    margin: 0;
  }

  .idle-meta-text,
  .meta-text {
    display: inline-flex;
    align-items: center;
    height: 22px;
    line-height: 1;
    font-size: 12px;
    font-weight: 500;
    color: #ffffff;
    white-space: nowrap;
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
    transform: translateY(1px);
  }

  .list-metadata .meta-text,
  .list-year,
  .list-runtime,
  .list-date-added {
    display: inline-flex;
    align-items: center;
    height: 16px;
    line-height: 1;
    font-size: 11px !important;
    font-weight: 500;
    color: #ffffff;
    white-space: nowrap;
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
    transform: translateY(0.5px);
  }

  .idle-dot,
  .meta-dot {
    opacity: 0.6;
    font-size: 12px;
    color: #ffffff;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    line-height: 1;
    transform: translateY(0.5px);
  }

  .list-metadata .meta-dot {
    opacity: 0.6;
    font-size: 11px !important;
    color: #ffffff;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 16px;
    line-height: 1;
    transform: translateY(0.5px);
  }

  .idle-rating-pill,
  .rating-pill,
  .poster-badge.rating-pill,
  .rating.rating-pill,
  .list-metadata .rating-pill {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 3px;
    background: rgba(245, 158, 11, 0.25);
    border: 1px solid rgba(245, 158, 11, 0.45);
    backdrop-filter: blur(4px);
    -webkit-backdrop-filter: blur(4px);
    color: #fbbf24;
    height: 22px;
    padding: 1px 6px 0 6px;
    border-radius: 4px;
    font-size: 12px;
    font-weight: 700;
    line-height: 1;
    box-sizing: border-box;
    flex-shrink: 0;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
  }

  .featured-hero-scrim .rating-pill,
  .featured-hero-scrim .genre-pill,
  .featured-side .rating-pill,
  .featured-side .genre-pill,
  .list-metadata .rating-pill,
  .list-metadata .genre-pill,
  .media-item.list-item .rating-pill,
  .media-item.list-item .genre-pill {
    font-size: 11px !important;
  }

  .idle-rating-pill ha-icon,
  .rating-pill ha-icon,
  .poster-badge.rating-pill ha-icon,
  .rating.rating-pill ha-icon,
  .list-metadata .rating-pill ha-icon {
    --mdc-icon-size: 12px;
    width: 12px;
    height: 12px;
    display: flex;
    align-items: center;
    justify-content: center;
    transform: translateY(-1px);
    margin: 0;
    padding: 0;
    flex-shrink: 0;
    color: #fbbf24;
  }

  .idle-rating-pill span,
  .rating-pill span,
  .poster-badge.rating-pill span,
  .rating.rating-pill span,
  .list-metadata .rating-pill span {
    display: inline-flex;
    align-items: center;
    line-height: 1;
    transform: translateY(-0.5px);
  }

  .idle-genre-pill,
  .genre-pill.idle-genre-pill,
  .genre-pill,
  .poster-badge.genre-pill,
  .runtime.genre-pill,
  .list-metadata .genre-pill {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: rgba(255, 255, 255, 0.14);
    border: 1px solid rgba(255, 255, 255, 0.24);
    backdrop-filter: blur(4px);
    -webkit-backdrop-filter: blur(4px);
    height: 22px;
    padding: 0 7px !important;
    border-radius: 4px;
    font-size: 12px;
    color: #ffffff;
    font-weight: 500;
    line-height: 1 !important;
    box-sizing: border-box;
    flex-shrink: 0;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
  }

  .idle-genre-pill span,
  .genre-pill span,
  .poster-badge.genre-pill span,
  .runtime.genre-pill span,
  .list-metadata .genre-pill span {
    display: inline-flex;
    align-items: center;
    line-height: 1;
  }
`, Ni = re`
  :host {
    display: block;
    height: 100%;
    width: 100%;
    background: none !important;
    position: relative;
    z-index: 1;
    --jf-card-bg: var(--ha-card-background, var(--card-background-color, #1c1c1c));
    --jf-primary: var(--primary-color, #18BCF2);
    --jf-text: var(--primary-text-color, #fff);
    --jf-text-secondary: var(--secondary-text-color, rgba(255, 255, 255, 0.7));
    --jf-divider: var(--divider-color, rgba(255, 255, 255, 0.12));
    --jf-poster-radius: var(--jellyha-poster-border-radius, 12px);
    --jf-transition: 0.2s ease-out;
    --jf-movie-badge: #AA5CC3;
    --jf-series-badge: #F2A218;
    --jf-border-color: var(--divider-color, rgba(255, 255, 255, 0.15));
    --jf-highlight: var(--primary-color, #18BCF2);
  }

  ha-card {
    background: var(--jf-card-bg);
    border-radius: var(--ha-card-border-radius, 12px);
    position: relative;
    z-index: 1; /* Lift slightly to ensure shadow is consistent */
    box-shadow: var(--ha-card-box-shadow, none);
    border: var(--ha-card-border, 1px solid var(--ha-card-border-color, var(--divider-color, #e0e0e0)));
    overflow: hidden;
    display: flex;
    flex-direction: column;
    height: 100%;
    width: 100%;
    margin: 0;
    box-sizing: border-box;
  }

  .card-spotlight {
    position: absolute;
    inset: 0;
    pointer-events: none;
    z-index: 0;
    overflow: hidden;
    border-radius: inherit;
  }

  .card-spotlight::before,
  .card-spotlight::after {
    content: '';
    position: absolute;
    bottom: -25%;
    width: 140%;
    height: 155%;
    pointer-events: none;
    will-change: transform, opacity;
    filter: blur(13px);
  }

  .card-spotlight::before {
    left: -30%;
    transform-origin: 26% 100%;
    background: conic-gradient(
      from -12deg at 26% 100%,
      transparent 0deg,
      rgba(255, 215, 90, 0.14) 11deg,
      rgba(255, 232, 140, 0.08) 18deg,
      transparent 28deg
    );
    animation: cardSpotlightLeft 11s ease-in-out infinite alternate;
  }

  .card-spotlight::after {
    right: -30%;
    transform-origin: 74% 100%;
    background: conic-gradient(
      from -16deg at 74% 100%,
      transparent 0deg,
      rgba(245, 195, 75, 0.13) 11deg,
      rgba(255, 224, 120, 0.07) 18deg,
      transparent 28deg
    );
    animation: cardSpotlightRight 13s ease-in-out infinite alternate;
  }

  @keyframes cardSpotlightLeft {
    0% {
      transform: rotate(-4deg);
      opacity: 0.78;
    }
    50% {
      transform: rotate(20deg);
      opacity: 1;
    }
    100% {
      transform: rotate(38deg);
      opacity: 0.85;
    }
  }

  @keyframes cardSpotlightRight {
    0% {
      transform: rotate(4deg);
      opacity: 0.85;
    }
    50% {
      transform: rotate(-20deg);
      opacity: 1;
    }
    100% {
      transform: rotate(-38deg);
      opacity: 0.78;
    }
  }

  .card-inner {
    border-radius: inherit; /* Inherit from ha-card to match theme */
    overflow: hidden;
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px 16px 8px;
  }

  .card-header h2 {
    margin: 0;
    font-size: 1.25rem;
    font-weight: 500;
    color: var(--jf-text);
  }

  .roulette-trigger-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: 999px;
    border: 1px solid rgba(255, 255, 255, 0.16);
    background: rgba(255, 255, 255, 0.08);
    color: var(--jf-text);
    font-size: 0.82rem;
    font-weight: 500;
    cursor: pointer;
    transition: background 0.15s ease, transform 0.15s ease;
    margin-left: auto;
  }

  .roulette-trigger-btn:hover {
    background: rgba(255, 255, 255, 0.16);
    transform: translateY(-1px);
  }

  .roulette-trigger-btn ha-icon {
    --mdc-icon-size: 18px;
    color: #f5d27a;
  }

  .roulette-trigger-btn.search-inline {
    height: 38px;
    width: 38px;
    padding: 0;
    justify-content: center;
    flex-shrink: 0;
    border-radius: 50%;
    background: rgba(20, 18, 22, 0.72);
    border: 1px solid rgba(245, 200, 92, 0.38);
    color: #f5d27a;
  }

  .roulette-trigger-btn.search-inline:hover {
    color: #ffe082;
    border-color: rgba(245, 200, 92, 0.65);
    background: rgba(245, 200, 92, 0.18);
    box-shadow: none;
  }

  .roulette-floating-btn {
    position: absolute;
    right: 12px;
    bottom: 10px;
    z-index: 6;
    width: 34px;
    height: 34px;
    border-radius: 50%;
    border: 1px solid rgba(245, 200, 92, 0.38);
    background: rgba(20, 18, 22, 0.82);
    backdrop-filter: blur(8px);
    -webkit-backdrop-filter: blur(8px);
    color: #f5d27a;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    box-shadow: 0 3px 10px rgba(0, 0, 0, 0.4);
    transition: transform 0.15s ease, background 0.15s ease, border-color 0.15s ease;
  }

  .roulette-floating-btn ha-icon {
    --mdc-icon-size: 18px;
    color: #f5d27a;
  }

  .roulette-floating-btn:hover {
    transform: translateY(-1px);
    color: #ffe082;
    background: rgba(245, 200, 92, 0.22);
    border-color: rgba(245, 200, 92, 0.65);
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.45);
  }

  .roulette-poster-tile {
    display: flex;
    flex-direction: column;
    width: 140px;
    justify-self: center;
    cursor: pointer;
    user-select: none;
    flex-shrink: 0;
  }

  .roulette-tile-poster {
    position: relative;
    width: 140px;
    aspect-ratio: 2 / 3;
    border-radius: var(--jf-poster-radius, 12px);
    overflow: hidden;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    background:
      conic-gradient(
        from 162deg at 50% -10%,
        transparent 0deg,
        rgba(255, 224, 130, 0.14) 18deg,
        transparent 36deg
      ),
      radial-gradient(circle at 50% 42%, rgba(245, 200, 92, 0.2) 0%, rgba(20, 18, 28, 0.96) 70%);
    border: 1px solid rgba(245, 200, 92, 0.45);
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.45), inset 0 0 24px rgba(245, 200, 92, 0.08);
    transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
    box-sizing: border-box;
  }

  .roulette-tile-poster::before {
    content: '';
    position: absolute;
    inset: 8px;
    border-radius: calc(var(--jf-poster-radius, 12px) - 4px);
    border: 1px dashed rgba(245, 200, 92, 0.38);
    pointer-events: none;
  }

  .roulette-poster-tile:hover .roulette-tile-poster {
    transform: translateY(-2px);
    border-color: rgba(245, 200, 92, 0.85);
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.55), 0 0 20px rgba(245, 200, 92, 0.28);
  }

  .roulette-tile-mark {
    font-size: 4.8rem;
    font-weight: 800;
    line-height: 1;
    background: linear-gradient(180deg, #fff8d6 0%, #f5c85c 55%, #b8861f 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    filter: drop-shadow(0 6px 16px rgba(245, 200, 92, 0.42));
  }

  .roulette-tile-title {
    margin-top: 8px;
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--jf-text, #fff);
    text-align: center;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .roulette-tile-subtitle {
    margin-top: 2px;
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    color: #f5c85c;
    text-align: center;
  }

  /* Search Bar Styles */
  .search-container {
    padding: 16px 16px 8px 16px; /* Increased top padding */
    display: flex;
    gap: 12px;
    align-items: center;
  }

  .search-input-wrapper,
  .search-select-wrapper {
    position: relative;
    display: flex;
    align-items: center;
  }

  .search-input-wrapper {
    flex: 1; /* Title search takes remaining space */
  }

  .search-select-wrapper {
    flex: 0 0 160px; /* Wider genre picker */
  }

  .search-input,
  .search-select {
    width: 100%;
    /* Use theme-aware transparent background */
    background: color-mix(in srgb, var(--jf-text), transparent 93%);
    border: 1px solid color-mix(in srgb, var(--jf-text), transparent 85%);
    border-radius: 20px; /* More round edges */
    padding: 8px 32px 8px 36px;
    color: var(--primary-text-color);
    font-size: 1rem;
    font-family: var(--mdc-typography-body1-font-family, var(--mdc-typography-font-family, Roboto, sans-serif)); /* Match HA font */
    outline: none;
    transition: background 0.2s, border-color 0.2s, box-shadow 0.2s;
    height: 42px; /* Ensure same height */
    appearance: none;
    -webkit-appearance: none;
    box-sizing: border-box; /* Ensure padding doesn't affect height width calculation */
  }

  .search-select {
    padding-right: 32px;
    padding-left: 16px;
    cursor: pointer;
  }

  .search-select option {
    /* Use solid background from theme to avoid transparency issues in darker themes */
    background: var(--paper-listbox-background-color, var(--primary-background-color, #1c1c1c));
    color: var(--primary-text-color);
  }

  .search-input:focus,
  .search-select:focus {
    background: color-mix(in srgb, var(--jf-text), transparent 90%);
    border-color: var(--primary-color);
    box-shadow: 0 0 0 1px var(--primary-color); /* Highlight focus */
  }

  .search-icon {
    position: absolute;
    left: 12px; /* Adjusted for rounded corners */
    color: var(--secondary-text-color);
    pointer-events: none;
    --mdc-icon-size: 20px;
  }

  .select-icon {
    position: absolute;
    right: 12px;
    color: var(--secondary-text-color);
    pointer-events: none;
    --mdc-icon-size: 20px;
  }

  .clear-search {
    position: absolute;
    right: 8px;
    background: none;
    border: none;
    color: var(--secondary-text-color);
    cursor: pointer;
    padding: 4px;
    display: flex;
    align-items: center;
    border-radius: 50%;
    transition: color 0.2s;
  }

  .clear-search:hover {
    color: var(--primary-text-color);
    background: rgba(var(--rgb-primary-text-color), 0.1);
  }

  .clear-search ha-icon {
    --mdc-icon-size: 18px;
  }

  /* Theme currently playing title */
  .media-item.playing .media-title,
  .media-item.playing .list-title {
    color: var(--jf-primary);
  }

  .card-content {
    padding: 0;
    padding-top: 12px;
    overflow: hidden;
    flex: 1; /* Allow content to fill remaining space */
    display: flex; /* Ensure children can fill height */
    flex-direction: column;
    min-height: 0; /* Critical for scrolling inside flex items */
  }

  /* Carousel Layout - Responsive with auto-fit */
  .carousel-wrapper {
    position: relative;
    overflow: hidden;
    touch-action: pan-y; /* Allow vertical scroll, handle horizontal swipe ourselves */
  }

  /* Center alignment uses text-align on wrapper + inline-flex on carousel */
  .carousel-wrapper.align-center {
    text-align: center;
  }

  .carousel {
    display: flex;
    gap: 16px;
    padding: 8px 16px 16px 16px;
    transition: transform 0.3s ease;
    justify-content: flex-start;
  }

  /* Center alignment: inline-flex shrinks to content, max-width allows scroll when needed */
  .carousel-wrapper.align-center .carousel {
    display: inline-flex;
    text-align: left;
    max-width: 100%;
    overflow-x: auto;
    scrollbar-width: none;
    -ms-overflow-style: none;
    padding-left: 0;
    padding-right: 0;
  }

  .carousel-wrapper.align-center .carousel::-webkit-scrollbar {
    display: none;
  }

  /* Spacers inside scrollable area for balanced centering */
  .carousel-wrapper.align-center .carousel::before,
  .carousel-wrapper.align-center .carousel::after {
    content: '';
  }

  .carousel.scrollable {
    overflow-x: auto;
    scrollbar-width: none;
    -ms-overflow-style: none;
  }

  .carousel.scrollable::-webkit-scrollbar {
    display: none;
  }

  .carousel.paginated {
    overflow-x: auto;
    scrollbar-width: none;
    -ms-overflow-style: none;
    -webkit-overflow-scrolling: touch;
    overscroll-behavior-x: none; /* Disable native browser navigation/rubber-banding to use custom */
  }

  .carousel.paginated::-webkit-scrollbar {
    display: none;
  }

  .carousel jellyha-media-item,
  .carousel .media-item {
    flex: 0 0 auto;
    width: auto;
  }

  /* Pagination Dots */
  .pagination-dots {
    display: flex;
    justify-content: center;
    gap: 8px;
    padding: 8px 0 12px;
  }

  .pagination-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--jf-text);
    opacity: 0.25;
    border: none;
    cursor: pointer;
    padding: 0;
    transition: background var(--jf-transition), transform var(--jf-transition), opacity var(--jf-transition);
    pointer-events: auto;
    z-index: 100;
  }

  .pagination-dot:hover {
    opacity: 0.5;
  }

  .pagination-dot.active {
    background: var(--jf-primary);
    opacity: 1;
    transform: scale(1.2);
  }

  /* Scroll Indicator - Elastic pill that stretches between dots */
  .scroll-indicator {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 6px;
    padding: 8px 0 12px;
    position: relative;
    z-index: 1; /* Below hovered media items */
  }

  /* Base scroll element */
  .scroll-dot {
    width: 8px;
    height: 8px;
    border-radius: 4px;
    background: var(--jf-text);
    opacity: 0.25;
    transition: width 0.15s ease-out, background 0.15s ease-out, border-radius 0.15s ease-out, opacity 0.15s ease-out;
  }

  /* Active dot */
  .scroll-dot.active {
    background: var(--jf-primary);
    opacity: 1;
  }

  /* Pill shape at start/end positions */
  .scroll-dot.pill {
    width: 20px;
  }

  /* Grid outer container to hold scrollable area + fixed indicator */
  .grid-outer {
    position: relative;
  }

  /* Grid Layout */
  .grid {
    display: grid;
    grid-template-columns: repeat(var(--jf-columns, 4), 1fr);
    gap: 16px;
    justify-items: center;
    padding: 8px 16px 16px 16px;
    min-width: fit-content;
  }

  .grid jellyha-media-item {
    width: auto;
    justify-self: center;
  }

  /* Auto-fill responsive grid when columns = 1 (Auto) */
  .grid.auto-columns {
    grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    justify-items: center;
    justify-content: center;
  }

  /* Horizontal Grid Mode (Infinite Scroll) */
  .grid.horizontal {
    display: grid;
    grid-auto-flow: column;
    grid-template-columns: auto; /* Let columns grow as needed */
    grid-template-rows: repeat(var(--jf-grid-rows, 2), auto);
    min-width: max-content; /* Force container to grow horizontally */
    gap: 16px;
    padding: 8px 16px 16px 16px;
  }

  .grid.horizontal jellyha-media-item,
  .grid.horizontal .media-item {
    min-width: 140px;
    width: auto;
    flex: 0 0 auto;
  }

  /* List Wrapper for pagination */
  .list-wrapper {
    position: relative;
    overflow-y: auto; /* Enable vertical scrolling */
    overflow-x: hidden; /* Prevent horizontal scrolling */
    width: 100%;
    box-sizing: border-box;
    height: 100%; /* Fill available space */
    touch-action: pan-y;
  }

  /* Grid Wrapper for pagination */
  .grid-wrapper {
    position: relative;
    overflow-x: auto;
    overflow-y: hidden;
    scrollbar-width: none;
    -ms-overflow-style: none;
    touch-action: auto; /* Allow both vertical and horizontal touch scrolling */
    -webkit-overflow-scrolling: touch; /* Smooth scrolling on iOS */
    overscroll-behavior-x: none;
  }

  .grid-wrapper::-webkit-scrollbar {
    display: none;
  }

  /* List Layout - supports 1-8 columns, responsive collapse when cramped */
  .list {
    display: grid;
    /* Uses exact column count with minmax(0, 1fr) so columns can shrink fluidly */
    grid-template-columns: repeat(var(--jf-list-columns, 1), minmax(0, 1fr));
    gap: 10px 14px;
    padding: 8px 14px 12px 14px;
    width: 100%;
    box-sizing: border-box;
  }

  .list jellyha-media-item {
    min-width: 0;
    width: 100%;
    display: block;
    box-sizing: border-box;
  }

  /* List item min-width handled via JavaScript ResizeObserver */

  /* Single column uses flex for better layout */
  .list.single-column {
    display: flex;
    flex-direction: column;
  }
  
  .list.single-column jellyha-media-item,
  .list.single-column .media-item {
    min-width: 0;
    width: 100%;
  }

  /* Extra bottom padding when pagination is enabled */
  .list.paginated {
    padding-bottom: 8px;
  }

  /* =========================================================================
     Featured Layout (Concept 1: Spotlight Hero)
     ========================================================================= */
  .featured-wrapper {
    position: relative;
    width: 100%;
    touch-action: pan-y;
    container-type: inline-size;
  }

  .featured {
    display: flex;
    align-items: stretch;
    gap: 10px;
    padding: 8px 14px 14px 14px;
    box-sizing: border-box;
    width: 100%;
    max-height: 460px;
  }

  .featured.single {
    justify-content: center;
  }

  .featured.single .featured-hero-container {
    flex: 0 0 auto;
    max-width: 290px;
    width: 100%;
    max-height: 435px;
    margin: 0 auto;
  }

  .featured-hero-container {
    flex: 0 0 42%;
    max-width: 290px;
    min-width: 180px;
    max-height: 435px;
    display: flex;
    flex-direction: column;
  }

  .featured.multi-column .featured-hero-container {
    flex: 0 0 auto;
    width: clamp(200px, 30%, 290px);
    max-width: 290px;
    max-height: 435px;
  }

  .featured.rows-2 .featured-hero-container {
    max-height: 250px;
    max-width: 175px;
    width: clamp(140px, 25%, 175px);
  }

  .featured.rows-2 .poster-container.featured-hero-poster {
    max-height: 250px;
  }

  .featured-hero-container .featured-main {
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
  }

  .media-item.featured-hero {
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    cursor: pointer;
    position: relative;
    z-index: 1;
    user-select: none;
    -webkit-user-select: none;
  }

  .media-item.featured-hero:hover {
    z-index: 10;
  }

  .poster-container.featured-hero-poster {
    width: 100% !important;
    height: 100% !important;
    max-height: 435px;
    flex: 1;
    aspect-ratio: 2/3;
    border-radius: var(--jf-poster-radius, 12px);
    overflow: visible;
    position: relative;
    border: none;
    box-shadow: none;
    background: transparent;
  }

  .poster-container.featured-hero-poster .poster-inner {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    border-radius: var(--jf-poster-radius, 12px);
    overflow: hidden;
    border: 1px solid var(--ha-card-border-color, var(--jf-border-color));
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.4);
    transition: transform var(--jf-transition), box-shadow var(--jf-transition), border-color var(--jf-transition);
    transform-origin: center center;
    transform: translate3d(0, 0, 0);
    will-change: transform;
    z-index: 1;
    box-sizing: border-box;
  }

  .media-item.featured-hero:hover .poster-inner {
    transform: scale(1.02);
    border-color: rgba(255, 255, 255, 0.45);
    box-shadow: 
      0 0 6px rgba(255, 255, 255, 0.08),
      0 8px 22px rgba(0, 0, 0, 0.5);
    z-index: 10;
  }

  .media-item.featured-hero.playing .poster-inner {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 
      0 0 16px rgba(24, 188, 242, 0.3),
      0 4px 16px rgba(0, 0, 0, 0.4);
    box-shadow: 
      0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%),
      0 4px 16px rgba(0, 0, 0, 0.4);
  }

  .media-item.featured-hero.playing:hover .poster-inner {
    transform: scale(1.02);
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 20%);
    box-shadow: 
      0 0 20px rgba(24, 188, 242, 0.45),
      0 8px 22px rgba(0, 0, 0, 0.5);
    box-shadow: 
      0 0 20px color-mix(in srgb, var(--jf-primary), transparent 50%),
      0 8px 22px rgba(0, 0, 0, 0.5);
    z-index: 10;
  }

  .poster-container.featured-hero-poster .poster {
    width: 100%;
    height: 100%;
    object-fit: cover;
    border-radius: inherit;
  }


  .featured-hero-scrim {
    position: absolute;
    inset: auto 0 0 0;
    padding: 40px 14px 14px 14px;
    background: linear-gradient(
      to top,
      rgba(0, 0, 0, 0.95) 0%,
      rgba(0, 0, 0, 0.75) 50%,
      rgba(0, 0, 0, 0.3) 80%,
      transparent 100%
    );
    display: flex;
    flex-direction: column;
    gap: 3px;
    z-index: 5;
    pointer-events: none;
  }

  .featured-hero-title {
    margin: 0;
    font-size: 1.15rem;
    font-weight: 700;
    color: #fff;
    line-height: 1.25;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    text-overflow: ellipsis;
    text-shadow: 0 2px 6px rgba(0, 0, 0, 0.9);
  }

  .featured-hero-subtitle {
    margin: -1px 0 0 0;
    font-size: 0.85rem;
    font-weight: 500;
    color: rgba(255, 255, 255, 0.9);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    line-height: 1.15;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.9);
  }

  /* Metadata Line & Now Playing Style Pills */
  .meta-line {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 0.8rem;
    line-height: 1;
    margin-top: 2px;
  }

  .meta-text-row {
    display: flex;
    align-items: center;
    gap: 2px 6px;
    row-gap: 2px;
    flex-wrap: wrap;
    line-height: 1;
  }

  .meta-pills-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 4px 6px;
    line-height: 1;
  }

  .meta-text {
    display: inline-flex;
    align-items: center;
    height: 16px;
    line-height: 1;
    font-size: 11px;
    font-weight: 500;
    color: var(--jf-text-secondary);
    white-space: nowrap;
    transform: translateY(0.5px);
  }

  .meta-dot {
    opacity: 0.6;
    font-size: 11px;
    color: var(--jf-text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 16px;
    line-height: 1;
    transform: translateY(0.5px);
  }

  /* Scrim overrides for hero poster metadata */
  .featured-hero-scrim .meta-text {
    font-size: 11px !important;
    color: rgba(255, 255, 255, 0.9);
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
  }

  .featured-hero-scrim .meta-dot {
    font-size: 11px !important;
    color: rgba(255, 255, 255, 0.6);
  }

  /* Featured Queue (Side items) */
  .featured-side {
    flex: 1;
    min-width: 0;
    display: grid;
    grid-template-columns: repeat(var(--jf-featured-columns, 1), minmax(0, 1fr));
    grid-template-rows: repeat(var(--jf-featured-rows, 3), 1fr);
    grid-auto-flow: column;
    gap: 10px;
  }

  .featured-side jellyha-media-item {
    display: flex;
    min-height: 0;
    min-width: 0;
    width: 100%;
    height: 100%;
  }

  .featured-side .media-item.list-item,
  .featured-side .media-item.featured-queue-item {
    height: 100%;
    min-height: 120px;
    width: 100%;
  }

  .media-item.featured-queue-item {
    flex: 1;
    width: 100%;
    height: 100%;
    min-height: 123px;
    display: flex;
    flex-direction: row;
    align-items: center;
    gap: 12px;
    padding: 8px 12px;
    background: color-mix(in srgb, var(--jf-text), transparent 96%);
    border: 1px solid var(--ha-card-border-color, rgba(255, 255, 255, 0.16));
    border-radius: var(--jf-poster-radius, 12px) !important;
    overflow: hidden;
    position: relative;
    box-sizing: border-box;
    box-shadow: 0 3px 10px rgba(0, 0, 0, 0.3);
    transition: transform 0.24s cubic-bezier(0.2, 0.8, 0.2, 1), border-color 0.24s ease, box-shadow 0.24s ease, background 0.24s ease;
    cursor: pointer;
  }

  .media-item.featured-queue-item:hover,
  .media-item.featured-queue-item:focus-visible {
    background: color-mix(in srgb, var(--jf-text), transparent 90%);
    border-color: rgba(255, 255, 255, 0.35);
    transform: translateX(4px);
    box-shadow: 
      0 0 4px rgba(255, 255, 255, 0.04),
      0 4px 14px rgba(0, 0, 0, 0.3);
  }

  .media-item.featured-queue-item:hover .poster-container.featured-queue-poster .poster-inner {
    transform: none !important;
    box-shadow: none !important;
    border: none !important;
  }

  .media-item.featured-queue-item.playing {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    background: color-mix(in srgb, var(--jf-primary), transparent 90%);
    box-shadow: 0 0 16px rgba(24, 188, 242, 0.3);
    box-shadow: 0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%);
  }

  .media-item.featured-queue-item.playing:hover {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 20%);
    box-shadow: 0 0 20px rgba(24, 188, 242, 0.45);
    box-shadow: 0 0 20px color-mix(in srgb, var(--jf-primary), transparent 50%);
  }

  .featured-queue-poster-wrapper {
    flex-shrink: 0;
  }

  .poster-container.featured-queue-poster {
    width: 68px !important;
    height: 102px !important;
    aspect-ratio: 2/3;
    border-radius: 6px;
    overflow: hidden;
    border: none !important;
    position: relative;
    box-shadow: 0 2px 8px rgba(0, 0, 0, 0.3);
  }

  .poster-container.featured-queue-poster .poster-inner {
    border-radius: 6px;
    width: 100%;
    height: 100%;
    position: relative;
    overflow: hidden;
  }

  .poster-container.featured-queue-poster .poster {
    width: 100%;
    height: 100%;
    object-fit: cover;
    border-radius: 6px;
  }

  .poster-container.featured-queue-poster .media-type-badge {
    font-size: 0.65rem;
    padding: 1px 5px;
    top: 4px;
    left: 4px;
    border-radius: 3px;
    letter-spacing: 0.2px;
  }

  .poster-container.featured-queue-poster .new-badge {
    font-size: 0.65rem;
    padding: 1px 5px;
    top: 4px;
    right: 4px;
    border-radius: 3px;
    letter-spacing: 0.2px;
  }

  .poster-container.featured-queue-poster .status-badge.watched {
    top: 4px;
    right: 4px;
    padding: 1px 5px;
    border-radius: 3px;
    font-size: 0.65rem;
  }

  .poster-container.featured-queue-poster .status-badge.watched ha-icon {
    --mdc-icon-size: 11px;
    margin: 0;
  }

  .poster-container.featured-queue-poster .status-badge.unplayed {
    top: 4px;
    right: 4px;
    padding: 1px 5px;
    border-radius: 3px;
    font-size: 0.65rem;
  }

  .featured-queue-info {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: 3px;
    overflow: hidden;
    padding-top: 14px;
  }

  .featured-queue-info .meta-text-row {
    flex-wrap: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .featured-queue-info .meta-pills-row {
    flex-wrap: nowrap;
    overflow: hidden;
  }

  .featured-queue-badges {
    position: absolute;
    top: 8px;
    right: 12px;
    z-index: 4;
    display: flex;
    align-items: center;
    gap: 4px;
    pointer-events: none;
  }

  .featured-queue-badges .media-type-badge,
  .featured-queue-badges .new-badge,
  .featured-queue-badges .status-badge {
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    line-height: 1;
  }

  .featured-queue-badges .media-type-badge,
  .featured-queue-badges .new-badge {
    padding: 1.5px 8px 0.5px 8px;
  }

  .featured-queue-badges .status-badge {
    padding: 0 6px;
  }

  .featured-queue-badges .status-badge ha-icon {
    --mdc-icon-size: 14px;
    margin: 0;
  }

  .featured-queue-title-container {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    width: 100%;
  }

  .featured-queue-subtitle,
  .featured-queue-series {
    margin: 0;
    font-size: 0.78rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    line-height: 1.15;
    box-sizing: border-box;
  }

  .featured-queue-title {
    margin: 0;
    font-size: 0.95rem;
    font-weight: 600;
    color: var(--jf-text);
    line-height: 1.2;
    max-height: 2.5em;
    overflow: hidden;
    word-break: break-word;
    transition: color 0.2s;
    box-sizing: border-box;
  }

  .media-item.featured-queue-item:hover .featured-queue-title {
    color: var(--jf-primary);
  }

  /* Cramped / Compact queue card layout (for 2+ columns) */
  .media-item.list-item.cramped,
  .media-item.featured-queue-item.cramped {
    flex-direction: column !important;
    justify-content: center !important;
    align-items: center !important;
    padding: 6px 8px !important;
    gap: 0 !important;
    height: 100% !important;
    min-height: 110px !important;
    box-sizing: border-box !important;
  }

  .media-item.list-item.cramped .list-info,
  .media-item.featured-queue-item.cramped .featured-queue-info {
    display: none !important;
  }

  .media-item.list-item.cramped .list-poster-wrapper,
  .media-item.featured-queue-item.cramped .featured-queue-poster-wrapper {
    margin: 0 auto !important;
    display: flex !important;
    justify-content: center !important;
    align-items: center !important;
    height: calc(100% - 10px) !important;
    max-height: 100px !important;
    z-index: 3 !important;
  }

  .media-item.list-item.cramped .poster-container,
  .media-item.featured-queue-item.cramped .poster-container.featured-queue-poster {
    width: auto !important;
    max-width: 72px !important;
    height: 100% !important;
    max-height: 100px !important;
    aspect-ratio: 2/3 !important;
    border-radius: var(--jf-poster-radius, 8px) !important;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.6) !important;
    border: none !important;
    margin: 0 auto !important;
    flex-shrink: 0 !important;
  }

  .media-item.list-item.cramped .poster-container .poster,
  .media-item.featured-queue-item.cramped .poster-container.featured-queue-poster .poster {
    width: 100%;
    height: 100%;
    object-fit: cover;
    border-radius: inherit;
  }

  .media-item.list-item.cramped .list-badges,
  .media-item.featured-queue-item.cramped .featured-queue-badges {
    position: absolute !important;
    top: 6px !important;
    right: 6px !important;
    float: none !important;
    max-width: calc(100% - 12px) !important;
    gap: 3px !important;
    flex-wrap: wrap !important;
    justify-content: flex-end !important;
    z-index: 4 !important;
  }

  .media-item.list-item.cramped .list-action,
  .media-item.featured-queue-item.cramped .featured-queue-action {
    position: absolute !important;
    bottom: 6px !important;
    right: 6px !important;
    z-index: 4 !important;
  }

  .media-item.list-item.cramped .list-card-backdrop-scrim,
  .media-item.featured-queue-item.cramped .featured-queue-backdrop-scrim {
    background: linear-gradient(
      180deg,
      rgba(0, 0, 0, 0.5) 0%,
      rgba(0, 0, 0, 0.25) 50%,
      rgba(0, 0, 0, 0.65) 100%
    ) !important;
  }

  .media-item.list-item.cramped:hover,
  .media-item.list-item.cramped:focus-visible,
  .media-item.featured-queue-item.cramped:hover,
  .media-item.featured-queue-item.cramped:focus-visible {
    transform: translateY(-2px) !important;
    border-color: rgba(255, 255, 255, 0.4) !important;
    box-shadow: 
      0 0 6px rgba(255, 255, 255, 0.08),
      0 6px 18px rgba(0, 0, 0, 0.45) !important;
  }

  /* Backdrop Fanart Background for Grid Cards */
  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop {
    background: #111;
    border: 1px solid var(--ha-card-border-color, rgba(255, 255, 255, 0.18));
    border-radius: var(--jf-poster-radius, 12px);
    padding: 8px;
    position: relative;
    overflow: hidden;
    box-sizing: border-box;
    align-items: center;
    transition: border-color var(--jf-transition), box-shadow var(--jf-transition);
  }

  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop:hover,
  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop:focus-visible {
    border-color: rgba(255, 255, 255, 0.45);
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.7);
  }

  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop.playing {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 0 0 16px rgba(24, 188, 242, 0.3);
    box-shadow: 0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%);
  }

  .grid-card-backdrop-container {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    border-radius: inherit;
    overflow: hidden;
    z-index: 1;
    pointer-events: none;
  }

  .grid-card-backdrop {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
    object-position: center;
    filter: brightness(1.05) saturate(1.05);
    transition: transform 0.4s cubic-bezier(0.2, 0.8, 0.2, 1), filter 0.3s ease;
  }

  .media-item.list-item .grid-card-backdrop {
    filter: blur(2px) brightness(0.92);
    -webkit-filter: blur(2px) brightness(0.92);
    transform: scale(1.03);
    transform-origin: center;
  }

  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop:hover .grid-card-backdrop {
    transform: scale(1.05);
    filter: brightness(1.1) saturate(1.1);
  }

  .media-item.list-item.has-backdrop:hover .grid-card-backdrop {
    transform: scale(1.05);
    filter: blur(2px) brightness(0.98);
    -webkit-filter: blur(2px) brightness(0.98);
  }

  .grid-card-backdrop-scrim {
    position: absolute;
    inset: 0;
    background: linear-gradient(
      180deg,
      rgba(0, 0, 0, 0.35) 0%,
      rgba(0, 0, 0, 0.6) 55%,
      rgba(0, 0, 0, 0.94) 100%
    );
    z-index: 2;
    pointer-events: none;
  }

  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop .poster-container {
    position: relative;
    z-index: 3;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.7);
    border: 1px solid rgba(255, 255, 255, 0.22);
  }

  .media-item:not(.featured-queue-item):not(.list-item).has-backdrop .media-info-below {
    position: relative;
    z-index: 3;
    width: 100%;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.9);
  }

  /* Backdrop Fanart Background for Featured Queue Cards */
  .media-item.featured-queue-item.has-backdrop {
    background: #111;
    border: 1px solid var(--ha-card-border-color, rgba(255, 255, 255, 0.18));
  }

  .featured-queue-backdrop-container {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    border-radius: inherit;
    overflow: hidden;
    z-index: 1;
    pointer-events: none;
  }

  .featured-queue-backdrop {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    object-fit: cover;
    object-position: center 25%;
    filter: blur(2px) brightness(0.92);
    -webkit-filter: blur(2px) brightness(0.92);
    transform: scale(1.03);
    transform-origin: center;
    transition: transform 0.4s cubic-bezier(0.2, 0.8, 0.2, 1), filter 0.3s ease;
  }

  .media-item.featured-queue-item:hover .featured-queue-backdrop {
    transform: scale(1.05);
    filter: blur(2px) brightness(0.98);
    -webkit-filter: blur(2px) brightness(0.98);
  }

  .media-item.featured-queue-item:hover .featured-queue-poster .poster-inner {
    transform: none;
    box-shadow: none;
    border-color: transparent;
  }

  .featured-queue-backdrop-scrim {
    position: absolute;
    inset: 0;
    background: linear-gradient(
      90deg,
      rgba(0, 0, 0, 0.35) 0%,
      rgba(0, 0, 0, 0.42) 35%,
      rgba(0, 0, 0, 0.58) 70%,
      rgba(0, 0, 0, 0.45) 100%
    );
    z-index: 2;
    pointer-events: none;
  }

  .media-item.featured-queue-item.has-backdrop .featured-queue-poster-wrapper {
    position: relative;
    z-index: 3;
  }

  .media-item.featured-queue-item.has-backdrop .poster-container.featured-queue-poster {
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.7);
    border: none !important;
  }

  .media-item.featured-queue-item .featured-queue-info {
    position: relative;
    z-index: 3;
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: 3px;
    flex: 1;
    min-width: 0;
  }

  .featured-queue-header-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    line-height: 1;
    margin-bottom: 2px;
  }

  .media-type-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    padding: 1.5px 8px 0.5px 8px;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    line-height: 1;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
    flex-shrink: 0;
    box-sizing: border-box;
  }

  .new-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    padding: 1.5px 8px 0.5px 8px;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    line-height: 1;
    background: #009ac7;
    color: #fff;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
    flex-shrink: 0;
    box-sizing: border-box;
  }

  .status-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    padding: 0 6px;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    line-height: 1;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    flex-shrink: 0;
    box-sizing: border-box;
  }

  .status-badge.inline-badge ha-icon {
    --mdc-icon-size: 14px;
    margin: 0;
  }

  .featured-queue-subtitle,
  .featured-queue-series {
    margin: 0;
    font-size: 0.76rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .media-item.featured-queue-item.has-backdrop .featured-queue-subtitle,
  .media-item.featured-queue-item.has-backdrop .featured-queue-series {
    color: rgba(255, 255, 255, 0.85);
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
  }

  .media-item.featured-queue-item.has-backdrop .featured-queue-title {
    color: #ffffff;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.9);
  }

  .media-item.featured-queue-item:hover .featured-queue-title,
  .media-item.featured-queue-item.has-backdrop:hover .featured-queue-title,
  .media-item.featured-queue-item:focus-visible .featured-queue-title,
  .media-item.featured-queue-item.has-backdrop:focus-visible .featured-queue-title {
    color: var(--jf-primary) !important;
  }

  .media-item.featured-queue-item.has-backdrop .meta-text {
    color: rgba(255, 255, 255, 0.9);
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
  }

  .media-item.featured-queue-item.has-backdrop .meta-dot {
    color: rgba(255, 255, 255, 0.6);
  }


  .media-item.featured-queue-item.has-backdrop .featured-queue-action {
    position: relative;
    z-index: 3;
  }

  .media-item.featured-queue-item.has-backdrop:hover,
  .media-item.featured-queue-item.has-backdrop:focus-visible {
    border-color: rgba(255, 255, 255, 0.35);
    box-shadow: 
      0 0 4px rgba(255, 255, 255, 0.04),
      0 4px 14px rgba(0, 0, 0, 0.3);
    transform: translateX(4px);
  }

  .media-item.featured-queue-item.has-backdrop.playing {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 0 0 14px color-mix(in srgb, var(--jf-primary), transparent 60%);
  }

  .list-action,
  .featured-queue-action {
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    padding-right: 4px;
  }

  .list-playing-icon,
  .featured-queue-playing-icon {
    --mdc-icon-size: 20px;
    color: var(--jf-primary);
    animation: pulse 1.5s infinite ease-in-out;
  }

  /* Responsive Stacking: On screens under 640px, stack hero and side cleanly */
  @media (max-width: 640px) {
    .featured {
      flex-direction: column;
      align-items: center;
      gap: 16px;
      padding: 12px 14px 16px 14px;
      max-height: none;
    }

    .featured-hero-container {
      flex: 0 0 auto;
      max-width: 250px;
      width: 100%;
      height: 375px;
      max-height: 380px;
    }

    .featured.multi-column .featured-hero-container {
      width: 100%;
      max-width: 250px;
      height: 375px;
      max-height: 380px;
    }

    .featured-side {
      width: 100%;
      gap: 10px;
      display: grid !important;
      grid-template-columns: repeat(var(--jf-featured-columns, 1), minmax(0, 1fr)) !important;
      grid-template-rows: repeat(3, auto) !important;
      grid-auto-flow: column;
    }

    .featured-side jellyha-media-item {
      flex: 0 0 auto;
      width: 100%;
    }

    .featured-side .media-item.list-item,
    .media-item.featured-queue-item {
      flex: 0 0 auto;
      min-height: 110px;
      padding: 8px 12px;
    }
  }

  .media-item.list-item {
    flex-direction: row;
    align-items: flex-start;
    gap: 10px;
    height: 136px;
    width: 100%;
    min-width: 0;
    box-sizing: border-box;
    overflow: hidden;
    position: relative;
    background: color-mix(in srgb, var(--jf-text), transparent 96%);
    border: 1px solid var(--ha-card-border-color, rgba(255, 255, 255, 0.18));
    border-radius: var(--jf-poster-radius, 12px);
    padding: 10px;
    box-shadow: 0 3px 10px rgba(0, 0, 0, 0.3);
    transition: transform 0.24s cubic-bezier(0.2, 0.8, 0.2, 1), border-color 0.24s ease, box-shadow 0.24s ease, background 0.24s ease;
  }

  .media-item.list-item:hover,
  .media-item.list-item:focus-visible {
    background: color-mix(in srgb, var(--jf-text), transparent 90%);
    border-color: rgba(255, 255, 255, 0.45);
    box-shadow: 
      0 0 4px rgba(255, 255, 255, 0.04),
      0 6px 18px rgba(0, 0, 0, 0.4);
    transform: translateX(4px);
  }

  .media-item.list-item.playing {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 0 0 16px rgba(24, 188, 242, 0.3);
    box-shadow: 0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%);
  }

  /* Specific override for List view */
  .media-item.list-item .poster-container {
    width: 76px !important;
    flex-shrink: 0;
    border: none !important;
  }

  /* Do not enhance poster border, zoom, or box-shadow on hover in list layout */
  .media-item.list-item:hover .poster-container,
  .media-item.list-item.has-backdrop:hover .poster-container {
    border: none !important;
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.7) !important;
    transform: none !important;
  }

  .media-item.list-item:hover .poster-inner,
  .media-item.list-item.has-backdrop:hover .poster-inner {
    transform: none !important;
    box-shadow: none !important;
    border: none !important;
  }

  /* Backdrop Fanart Background for List Cards */
  .media-item.list-item.has-backdrop {
    background: #111;
    border: 1px solid var(--ha-card-border-color, rgba(255, 255, 255, 0.18));
    border-radius: var(--jf-poster-radius, 12px);
    padding: 10px;
    position: relative;
    overflow: hidden;
    box-sizing: border-box;
    height: 136px;
    width: 100%;
    min-width: 0;
    transition: border-color 0.24s ease, box-shadow 0.24s ease, transform 0.24s cubic-bezier(0.2, 0.8, 0.2, 1);
  }

  .media-item.list-item.has-backdrop:hover,
  .media-item.list-item.has-backdrop:focus-visible {
    background: #111;
    border-color: rgba(255, 255, 255, 0.45);
    box-shadow: 
      0 0 4px rgba(255, 255, 255, 0.04),
      0 6px 18px rgba(0, 0, 0, 0.4);
    transform: translateX(4px);
  }

  .media-item.list-item.has-backdrop.playing {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 0 0 16px rgba(24, 188, 242, 0.3);
    box-shadow: 0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%);
  }

  .media-item.list-item .list-poster-wrapper,
  .media-item.list-item.has-backdrop .list-poster-wrapper {
    position: relative;
    z-index: 3;
  }

  .featured-side .poster-container,
  .media-item.list-item .poster-container,
  .media-item.list-item.has-backdrop .poster-container {
    box-shadow: 0 4px 16px rgba(0, 0, 0, 0.7);
    border: none !important;
  }

  .media-item.list-item .list-info,
  .media-item.list-item.has-backdrop .list-info {
    position: relative;
    z-index: 3;
  }

  .media-item.list-item.has-backdrop .list-info {
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.9);
  }

  .media-item.list-item.has-backdrop .list-title {
    color: #fff;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.9);
  }

  .media-item.list-item.has-backdrop .list-subtitle {
    color: rgba(255, 255, 255, 0.85);
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
  }

  .media-item.list-item.has-backdrop .list-description {
    color: rgba(255, 255, 255, 0.8);
    text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
  }

  .list-card-backdrop-scrim {
    position: absolute;
    inset: 0;
    background: linear-gradient(
      90deg,
      rgba(0, 0, 0, 0.35) 0%,
      rgba(0, 0, 0, 0.42) 35%,
      rgba(0, 0, 0, 0.58) 70%,
      rgba(0, 0, 0, 0.45) 100%
    );
    z-index: 2;
    pointer-events: none;
  }

  /* List poster wrapper */
  .list-poster-wrapper {
    display: flex;
    flex-direction: column;
    justify-content: flex-start;
    align-self: flex-start;
    flex-shrink: 0;
  }

  /* Vertical alignment when title is hidden - align with poster top */
  .list-item.no-title .list-info {
    padding-top: 4px;
  }

  /* List info container */
  .list-info {
    flex: 1 1 0;
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
    width: 100%;
    height: 100%;
    overflow: hidden;
    justify-content: flex-start;
    padding-top: 5px;
    box-sizing: border-box;
  }

  .list-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 6px;
    width: 100%;
    min-width: 0;
  }

  .list-title-container {
    flex: 1 1 0;
    min-width: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .list-title {
    margin: 3px 0 0 0;
    font-size: 1.0rem;
    font-weight: 600;
    color: var(--jf-text);
    line-height: 1.25;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
  }

  .list-subtitle {
    margin: 1px 0 0 0;
    font-size: 0.84rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    line-height: 1.2;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
    transition: color 0.2s ease;
  }

  .media-item.list-item:hover .list-subtitle {
    color: var(--jf-text);
  }

  .list-badges {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
    margin-left: auto;
    margin-top: -5px;
  }

  .list-header .media-type-badge.list-type-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    letter-spacing: 0.3px;
    text-transform: uppercase;
    padding: 1.5px 8px 0.5px 8px;
    line-height: 1;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .list-badges .new-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    letter-spacing: 0.3px;
    text-transform: uppercase;
    padding: 1.5px 8px 0.5px 8px;
    line-height: 1;
    background: #009ac7;
    color: #fff;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .list-badges .status-badge.inline-badge {
    position: static !important;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 22px;
    box-sizing: border-box;
    border-radius: 4px;
    font-size: 0.78rem;
    font-weight: 800;
    line-height: 1;
    padding: 0 6px;
    box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
    pointer-events: none;
    flex-shrink: 0;
  }

  .list-badges .status-badge.inline-badge ha-icon {
    --mdc-icon-size: 14px;
    margin: 0;
  }

  ${Oi}

  .media-item.list-item .list-meta-pills {
    display: flex !important;
    flex-direction: row !important;
    align-items: center !important;
    flex-wrap: nowrap !important;
    overflow: hidden !important;
    gap: 5px;
    min-width: 0;
    max-width: 100%;
  }

  .media-item.list-item .list-genre-pill {
    display: inline-flex !important;
    align-items: center;
    justify-content: center;
    max-width: 95px;
    min-width: 0;
    overflow: hidden !important;
    white-space: nowrap !important;
    flex-shrink: 1 !important;
    padding: 0 6px !important;
    box-sizing: border-box;
  }

  .media-item.list-item .list-genre-pill span {
    display: inline-block !important;
    overflow: hidden !important;
    text-overflow: ellipsis !important;
    white-space: nowrap !important;
    max-width: 100%;
    min-width: 0;
  }

  .list-type-badge.movie {
    background: var(--jf-movie-badge);
  }

  .list-type-badge.series,
  .list-type-badge.episode {
    background: var(--jf-series-badge);
  }

  .list-description {
    margin: 0;
    font-size: 11px !important;
    color: var(--jf-text-secondary);
    line-height: 1.3;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    text-overflow: ellipsis;
    max-height: calc(1.3em * 2);
    box-sizing: border-box;
  }

  .media-item.list-item.has-subtitle .list-description,
  .media-item.list-item:has(.list-subtitle) .list-description,
  .media-item.list-item.meta-wrapped .list-description {
    -webkit-line-clamp: 1;
    max-height: calc(1.3em * 1);
  }

  /* Remove hover overlay for list layout */
  .media-item.list-item .hover-overlay {
    display: none;
  }

  /* Keep badges visible in list layout */
  .media-item.list-item:hover .rating,
  .media-item.list-item:hover .runtime {
    opacity: 1;
  }

  /* Emphasize metadata on hover */
  .media-item.list-item:hover .list-title {
    color: var(--jf-primary);
  }

  .media-item.list-item:hover .list-info {
    transform: none;
    transition: none;
  }

  .media-item.list-item:hover .list-year,
  .media-item.list-item:hover .list-runtime,
  .media-item.list-item:hover .list-date-added {
    color: var(--jf-text);
  }

  /* Media Item Container - NO MOVEMENT on hover */
  .media-item {
    position: relative;
    display: flex;
    flex-direction: column;
    cursor: pointer;
    width: auto;
    z-index: 1;
    user-select: none;
    -webkit-user-select: none;
    -webkit-touch-callout: none;
    transition: transform 0.15s ease-out;
  }

  .media-item:hover {
    z-index: 10; /* Bring hovered item forward so shadow shows above other elements */
  }

  .media-item:focus {
    outline: none;
  }

  .media-item:focus-visible {
    outline: none;
  }

  .media-item:focus-visible .poster-container {
    box-shadow: 0 0 0 2px rgba(255, 255, 255, 0.35);
  }

  /* Poster Container with border */
  .poster-container {
    position: relative;
    width: 140px;
    aspect-ratio: 2/3;
    border-radius: var(--jf-poster-radius);
    overflow: visible;
    background: var(--jf-divider);
    border: 1px solid var(--jf-border-color);
    transition: border-color var(--jf-transition);
  }

  /* Brighter border on hover for dark theme */
  .poster-container:hover {
    border-color: rgba(255, 255, 255, 0.7);
  }

  /* Theme border for currently playing item */
  .media-item.playing .poster-container {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 38%);
    box-shadow: 0 0 16px rgba(24, 188, 242, 0.3);
    box-shadow: 0 0 16px color-mix(in srgb, var(--jf-primary), transparent 65%);
  }

  .media-item.playing:hover .poster-container {
    border-color: var(--jf-primary);
    border-color: color-mix(in srgb, var(--jf-primary), transparent 20%);
    box-shadow: 0 0 20px rgba(24, 188, 242, 0.45);
    box-shadow: 0 0 20px color-mix(in srgb, var(--jf-primary), transparent 50%);
  }

  .poster-inner {
    position: absolute;
    inset: 0;
    border-radius: var(--jf-poster-radius);
    overflow: hidden;
    transition: transform var(--jf-transition), box-shadow var(--jf-transition);
    z-index: 1;
    transform-origin: center center;
    transform: translate3d(0, 0, 0);
    will-change: transform;
    backface-visibility: hidden;
    -webkit-backface-visibility: hidden;
    image-rendering: high-quality;
    image-rendering: -webkit-optimize-contrast;
    filter: blur(0);
    -webkit-filter: blur(0);
  }

  /* Only the poster pops out on hover, stays in place */
  .media-item:hover .poster-inner {
    transform: scale(1.05);
    /* Dual shadow: white glow for dark themes, dark shadow for light themes */
    box-shadow: 
      0 0 10px rgba(255, 255, 255, 0.15),
      0 4px 8px rgba(0, 0, 0, 0.25);
    z-index: 10; /* Above scroll indicator */
    border: 1px solid rgba(255, 255, 255, 0.5);
    border-radius: var(--jf-poster-radius);
  }

  /* Press effect for mobile/touch */
  /* Pulse animation for confirming hold action */
  @keyframes holdPulse {
    0% { transform: scale(0.96); }
    50% { transform: scale(0.92); }
    100% { transform: scale(0.96); }
  }

  .poster-container.hold-pulse {
    animation: holdPulse 0.3s ease-in-out;
  }

  /* Card click and press effect on the whole card (not poster) */
  .media-item:active,
  .media-item.active-press {
    transform: scale(0.98);
    transition: transform 0.08s ease-out;
  }

  .media-item.list-item:active,
  .media-item.list-item.active-press,
  .media-item.featured-queue-item:active,
  .media-item.featured-queue-item.active-press {
    transform: translateX(2px) scale(0.98) !important;
    transition: transform 0.08s ease-out !important;
  }

  .media-item:active .poster-container,
  .media-item.active-press .poster-container {
    transform: none !important;
  }

  /* Disable vignette overlay for list items on hover */
  .media-item.list-item .poster-inner::after,
  .media-item.list-item:hover .poster-inner::after {
    display: none !important;
  }

  .poster {
    width: 100%;
    height: 100%;
    object-fit: cover;
    opacity: 0;
    transition: opacity var(--jf-transition);
  }

  .poster.loaded {
    opacity: 1;
  }

  /* Skeleton loader */
  .poster-skeleton {
    position: absolute;
    inset: 0;
    background: linear-gradient(
      90deg,
      var(--jf-divider) 25%,
      rgba(255, 255, 255, 0.1) 50%,
      var(--jf-divider) 75%
    );
    background-size: 200% 100%;
    animation: skeleton-loading 1.5s infinite;
  }

  .poster.loaded + .poster-skeleton {
    display: none;
  }

  @keyframes skeleton-loading {
    0% { background-position: 200% 0; }
    100% { background-position: -200% 0; }
  }

  /* Error fallback - stop animation and show placeholder icon */
  .poster-skeleton.error {
    animation: none;
    background: var(--jf-divider);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .poster-skeleton.error::after {
    content: '🎬';
    font-size: 2rem;
    opacity: 0.4;
  }

  /* Media Type Badge (MOVIE/SERIES) - Top Left - matches new-badge style */
  .media-type-badge {
    position: absolute;
    top: 6px;
    left: 6px;
    padding: 2px 8px 1px 8px;
    border-radius: 4px;
    font-size: 0.8rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    color: #fff;
    z-index: 5;
    box-shadow: 0 2px 4px rgba(0,0,0,0.3);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
  }

  .media-type-badge.movie {
    background: var(--jf-movie-badge);
  }

  .media-type-badge.series {
    background: var(--jf-series-badge);
  }

  /* New Badge - Top Right */
  .new-badge {
    position: absolute;
    top: 6px;
    right: 6px;
    background: #009ac7;
    color: #fff;
    padding: 2px 8px 1px 8px;
    border-radius: 4px;
    font-size: 0.8rem;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    z-index: 5;
    box-shadow: 0 2px 4px rgba(0,0,0,0.3);
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
  }

  /* Status Badge (Watched/Unplayed) - Top Right */
  .status-badge {
    position: absolute;
    top: 6px;
    right: 6px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    z-index: 5;
    box-shadow: 0 2px 4px rgba(0,0,0,0.3);
  }

  /* Watched Checkmark - Rectangular Green */
  .status-badge.watched {
    padding: 2px 8px 1px 8px;
    font-weight: 800;    
    border-radius: 4px;
    background: #14B8A6;
    color: #fff;
    font-size: 0.8rem;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
  }

  .status-badge.watched ha-icon {
    --mdc-icon-size: 14px;
    margin-top: -1px;
  }

  /* Unplayed Count - Theme Colored Badge */
  .status-badge.unplayed {
    padding: 2px 8px 1px 8px;
    border-radius: 4px;
    background: #009ac7;
    color: #fff;
    font-size: 0.8rem;
    font-weight: 800;
    text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
  }

  /* Poster Overlay Badges - Bottom corners (aesthetics centralized in sharedMetaRowStyles) */
  .rating {
    position: absolute;
    bottom: 6px;
    right: 6px;
    z-index: 5;
    transition: opacity var(--jf-transition);
  }

  .media-item:hover .rating {
    opacity: 0;
  }

  .runtime {
    position: absolute;
    bottom: 6px;
    left: 6px;
    z-index: 5;
    transition: opacity var(--jf-transition);
  }

  .media-item:hover .runtime {
    opacity: 0;
  }

  /* Hover Overlay with bottom gradient - FORCE WHITE TEXT */
  .hover-overlay {
    position: absolute;
    inset: 0;
    background: linear-gradient(
      to top,
      rgba(0, 0, 0, 0.95) 0%,
      rgba(0, 0, 0, 0.85) 25%,
      rgba(0, 0, 0, 0.5) 50%,
      transparent 100%
    );
    display: flex;
    flex-direction: column;
    justify-content: flex-end;
    padding: 10px;
    opacity: 0;
    transition: opacity var(--jf-transition);
    border-radius: var(--jf-poster-radius);
    z-index: 7;
  }

  .media-item:hover .hover-overlay {
    opacity: 1;
  }

  .hover-overlay .overlay-year {
    font-size: 0.85rem;
    font-weight: 600;
    color: #fff !important;
    margin-bottom: 2px;
  }

  .hover-overlay .overlay-title {
    font-size: 0.9rem;
    font-weight: 600;
    color: #fff !important;
    margin: 0 0 6px 0;
    line-height: 1.2;
  }

  .hover-overlay .overlay-description {
    font-size: 0.7rem;
    color: rgba(255, 255, 255, 0.9) !important;
    margin: 0;
    line-height: 1.3;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .hover-overlay .overlay-genres {
    font-size: 0.65rem;
    color: rgba(255, 255, 255, 0.65) !important;
    margin: 2px 0 4px 0;
    line-height: 1.3;
    overflow: hidden;
    text-overflow: ellipsis;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
  }

  /* Censor Bar Overlay - Aggressive Style */
  .censor-bar {
    position: absolute;
    top: 50%;
    left: -4%;
    right: -2%;
    transform: translateY(calc(-50%)) rotate(-5deg);
    background: #000;
    color: #fff;
    padding: 4px 4px;
    text-align: center;
    z-index: 6;
    box-shadow: 0 4px 10px rgba(0,0,0,0.5);
    border-top: 2px solid white;
    border-bottom: 2px solid white;
    width: 105%;
    display: flex;
    justify-content: center;
    align-items: center;
  }

  .censor-bar span {
    font-family: 'Impact', 'Arial Black', sans-serif;
    font-size: 1.4rem;
    font-weight: 900;
    text-transform: uppercase;
    line-height: 1.1;
    letter-spacing: 0.8px; /* Slightly increased for better readability */
    text-shadow: 2px 2px 0px #000;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
    max-width: 85%; /* Ensure text stays within visible poster area since bar is wider */
  }

  /* Highlight Style for Next Up */
  .censor-bar.highlight {
    background: var(--jf-series-badge);
    border-color: rgba(255, 255, 255, 0.95);
    box-shadow: 0 4px 12px rgba(0,0,0,0.6);
    z-index: 7;
    transform: translateY(calc(-50%)) rotate(-6deg) scale(1.05);
  }
  
  /* List specific adjustments for Censor Bar */
  .censor-bar.list-bar {
    padding: 2px 2px;
    /* Adjust position for smaller poster */
    transform: translateY(calc(-50%)) rotate(-3deg);
  }

  .censor-bar.list-bar span {
    font-size: 0.9rem; /* Smaller text for list view */
    letter-spacing: 0.3px;
  }

  /* Metadata Below Image (Default View) */
  .media-info-below {
    padding: 6px 2px 0;
    text-align: center;
    max-width: 140px;
    transition: transform var(--jf-transition);
  }

  /* Metadata Above Image */
  .media-info-above {
    padding: 0 2px 4px;
    text-align: center;
    max-width: 140px;
    transition: transform var(--jf-transition);
  }

  .media-info-above .media-title {
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--jf-text);
    margin: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    line-height: 1.3;
  }

  .media-info-above .media-year {
    font-size: 0.9rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    margin: 2px 0 0 0;
  }

  .media-info-above .media-date-added {
    font-size: 0.9rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    margin: 0;
    opacity: 0.8;
    transition: font-weight var(--jf-transition);
  }

  .media-item:hover .media-info-above .media-date-added {
    font-weight: 600;
  }

  .media-item:hover .media-info-above {
    transform: translateY(-4px);
  }

  .media-item:hover .media-info-above .media-title {
    font-weight: 700;
    color: var(--jf-primary);
  }

  .media-item:hover .media-info-above .media-year {
    font-weight: 600;
  }

  .media-item:hover .media-info-below {
    transform: translateY(4px);
  }

  .media-info-below .media-title {
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--jf-text);
    margin: 0 0 2px 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    line-height: 1.3;
    transition: font-weight var(--jf-transition), color var(--jf-transition);
  }

  .media-item:hover .media-info-below .media-title {
    font-weight: 700;
    color: var(--jf-primary);
  }

  .media-info-below .media-year {
    font-size: 0.9rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    margin: 2px 0 0 0;
    transition: font-weight var(--jf-transition);
  }

  .media-item:hover .media-info-below .media-year {
    font-weight: 600;
  }

  .media-info-below .media-date-added {
    font-size: 0.9rem;
    font-weight: 500;
    color: var(--jf-text-secondary);
    margin: 0;
    opacity: 0.8;
    transition: font-weight var(--jf-transition);
  }

  .media-item:hover .media-info-below .media-date-added {
    font-weight: 600;
  }

  /* Now Playing Overlay on Poster */
  .now-playing-overlay {
    position: absolute;
    inset: 0;
    background: rgba(0, 0, 0, 0.4);
    display: flex;
    justify-content: center;
    align-items: center;
    z-index: 10;
    border-radius: var(--jf-poster-radius);
    animation: fadeIn 0.3s ease-out;
    cursor: pointer;
  }

  .now-playing-controls {
    display: flex;
    justify-content: center;
    align-items: center;
    z-index: 3;
  }

  .now-playing-controls .play-pause-wrapper {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    touch-action: none;
    border-radius: 50%;
  }

  .now-playing-controls ha-icon-button {
    --mdc-icon-button-size: 40px;
    --mdc-icon-size: 28px;
    --mdc-ripple-color: transparent;
    color: #fff;
    background: rgba(255, 255, 255, 0.15) !important;
    border-radius: 50% !important;
    transition: background 0.2s;
    overflow: hidden;
    cursor: pointer;
  }

  .now-playing-controls ha-icon-button:hover {
    background: rgba(255, 255, 255, 0.25) !important;
  }

  .now-playing-controls ha-icon-button ha-icon {
    display: flex;
    align-items: center;
    justify-content: center;
    color: #fff;
  }

  /* Stop ring SVG */
  .now-playing-controls .stop-ring {
    position: absolute;
    top: 50%;
    left: 50%;
    width: 40px;
    height: 40px;
    transform: translate(-50%, -50%);
    pointer-events: none;
    z-index: 10;
  }

  /* Stop confirmed pulse animation */
  .now-playing-controls .play-pause-wrapper.stop-pulse {
    animation: stopPulse 0.5s ease-out;
  }

  @keyframes stopPulse {
    0% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.5); }
    50% { transform: scale(1.15); box-shadow: 0 0 0 12px rgba(239, 68, 68, 0); }
    100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
  }
  @keyframes fadeIn {
    from { opacity: 0; }
    to { opacity: 1; }
  }
  /* Loading state */
  .loading {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 200px;
    color: var(--jf-text-secondary);
  }

  /* Error state */
  .error {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    min-height: 200px;
    padding: 16px;
    text-align: center;
    color: var(--error-color, #F25C54);
  }

  .error ha-icon {
    --mdc-icon-size: 48px;
    margin-bottom: 8px;
  }

  /* Empty state */
  .empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    min-height: 200px;
    padding: 16px;
    text-align: center;
    color: var(--jf-text-secondary);
  }

  .empty ha-icon {
    --mdc-icon-size: 48px;
    margin-bottom: 8px;
    opacity: 0.5;
  }

  /* Responsive - smaller screens */
  @media (max-width: 600px) {
    .poster-container,
    .roulette-poster-tile,
    .roulette-tile-poster {
      width: 120px;
    }

    .roulette-tile-mark {
      font-size: 4.2rem;
    }

    .media-info-below {
      max-width: 120px;
    }

    .hover-overlay .overlay-description {
      -webkit-line-clamp: 2;
    }
  }
  @keyframes spin {
    from { transform: rotate(0deg); }
    to { transform: rotate(360deg); }
  }

  .spinning {
    animation: spin 1s linear infinite;
    transform-origin: center;
  }

  /* Smart Pagination (Sliding Window) - iOS Style */
  .pagination-container.smart {
    overflow: hidden !important;
    max-width: 80px; /* Approx 5 dots (8px + 8px gap * 5) */
    margin: 0 auto;
    padding: 8px 0 12px;
    position: relative;
    z-index: 100;
  }

  .pagination-track {
    display: flex;
    gap: 8px; /* Match standard gap */
    transition: transform 0.3s cubic-bezier(0.25, 0.8, 0.25, 1);
    will-change: transform;
    justify-content: flex-start;
    padding-left: 0;
  }

  /* Smart Dot - Clone of .pagination-dot to ensure visual match */
  .smart-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--jf-text);
    opacity: 0.25;
    border: none;
    cursor: pointer;
    padding: 0;
    transition: background var(--jf-transition), transform 0.3s ease, opacity 0.3s ease;
    pointer-events: auto;
    flex-shrink: 0;
  }

  .smart-dot:hover {
    opacity: 0.5;
  }

  .smart-dot.active {
    background: var(--jf-primary);
    opacity: 1;
    transform: scale(1.2);
  }

  /* Smart Dot Specific Modifiers */
  .smart-dot.small {
    transform: scale(0.6);
    opacity: 0.6;
  }

  .smart-dot.hidden {
    transform: scale(0);
    opacity: 0;
    pointer-events: none;
  }


  /* Touch Action Optimization - Prevent double-tap zoom delay */
  .pagination-dot,
  .smart-dot,
  .media-item,
  ha-icon-button {
    touch-action: manipulation;
  }

  /* Reduced Motion Support - Respect user preference */
  @media (prefers-reduced-motion: reduce) {
    *,
    *::before,
    *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
    }

    /* Disable skeleton animation */
    .poster-skeleton {
      animation: none;
      background: var(--jf-divider);
    }

    /* Keep transforms for layout but remove transitions */
    .carousel,
    .pagination-dot,
    .scroll-dot,
    .poster-inner,
    .hover-overlay,
    .media-item {
      transition: none !important;
    }
  }
`;
function Pa(e) {
  if (e?.power_entity)
    return e.power_entity;
  const t = e?.entity;
  if (t && !t.startsWith("sensor.") && !t.startsWith("binary_sensor."))
    return t;
}
function Ut(e, t, i) {
  if (!t || !e || !e.states)
    return { isAvailable: !1, isStateless: !1, isOn: !1 };
  const a = e.states[t];
  if (!a)
    return { isAvailable: !1, isStateless: !1, isOn: !1 };
  if (i && e.states[i]) {
    const h = e.states[i], u = h.state.toLowerCase();
    return {
      isAvailable: u !== "unavailable" && u !== "unknown",
      isStateless: !1,
      isOn: u === "on" || u === "playing" || u === "paused" || u === "idle" || u === "home" || u === "active",
      state: h.state,
      entityId: i
    };
  }
  const s = t.split(".")[0], o = s === "script" || s === "button" || s === "scene", r = a.state.toLowerCase(), n = r !== "unavailable" && r !== "unknown";
  let c = !1;
  return o ? c = r === "on" : s === "media_player" ? c = r === "on" || r === "playing" || r === "paused" || r === "idle" || r === "buffering" : c = r === "on" || r === "playing" || r === "home" || r === "active", {
    isAvailable: n,
    isStateless: o,
    isOn: c,
    state: a.state,
    entityId: t
  };
}
async function Ta(e, t, i) {
  if (!e || !t) return;
  const a = t.split(".")[0], s = Ut(e, t, i);
  try {
    if (a === "script")
      await e.callService("script", "turn_on", { entity_id: t });
    else if (a === "button")
      await e.callService("button", "press", { entity_id: t });
    else if (a === "scene")
      await e.callService("scene", "turn_on", { entity_id: t });
    else if (a === "media_player")
      if (s.isOn)
        try {
          await e.callService("media_player", "turn_off", { entity_id: t });
        } catch {
          await e.callService("homeassistant", "toggle", { entity_id: t });
        }
      else
        try {
          await e.callService("media_player", "turn_on", { entity_id: t });
        } catch {
          await e.callService("homeassistant", "toggle", { entity_id: t });
        }
    else a === "switch" || a === "light" || a === "input_boolean" ? await e.callService("homeassistant", "toggle", { entity_id: t }) : await e.callService("homeassistant", "toggle", { entity_id: t });
  } catch (o) {
    console.error(`[JellyHA] Failed to call power action for ${t}:`, o);
  }
}
function ja(e) {
  try {
    if (typeof localStorage < "u") {
      const t = localStorage.getItem(`jellyha_volume_${e}`);
      if (t !== null) {
        const i = Number(t);
        if (!isNaN(i) && i >= 0 && i <= 1)
          return i;
      }
    }
  } catch {
  }
}
function Ui(e, t) {
  try {
    typeof localStorage < "u" && localStorage.setItem(`jellyha_volume_${e}`, String(t));
  } catch {
  }
}
function Bt(e, t, i, a) {
  const s = t || i;
  if (!s || !e || !e.states || !e.states[s])
    return {
      canControl: !1,
      volumeLevel: 0,
      volumePercent: 0,
      isMuted: !1
    };
  const o = e.states[s], r = o.attributes;
  let n;
  if (r.volume_level !== void 0 && r.volume_level !== null) {
    const _ = Number(r.volume_level);
    isNaN(_) || (n = _ > 1 ? _ / 100 : _);
  }
  if (n === void 0) {
    const _ = s.endsWith("_2") ? s.slice(0, -2) : `${s}_2`, m = e.states[_];
    if (m?.attributes?.volume_level !== void 0 && m.attributes.volume_level !== null) {
      const g = Number(m.attributes.volume_level);
      isNaN(g) || (n = g > 1 ? g / 100 : g);
    }
  }
  n === void 0 && typeof a == "number" && (n = a / 100), n === void 0 && (n = ja(s));
  const c = typeof n == "number" ? Math.max(0, Math.min(1, n)) : 0, h = Math.round(c * 100);
  n !== void 0 && Ui(s, c);
  const u = !!r.is_volume_muted;
  return {
    canControl: o.state !== "unavailable" && o.state !== "unknown",
    volumeLevel: c,
    volumePercent: h,
    isMuted: u,
    entityId: s
  };
}
async function Bi(e, t, i) {
  if (!e || !t) return;
  const a = Math.max(0, Math.min(1, i));
  Ui(t, a);
  const s = t.split(".")[0];
  try {
    s === "media_player" && await e.callService("media_player", "volume_set", {
      entity_id: t,
      volume_level: a
    });
  } catch (o) {
    console.error(`[JellyHA] Failed to set volume level for ${t}:`, o);
  }
}
async function Aa(e, t, i, a) {
  if (!e || !t || !e.states[t]) return 0;
  e.states[t];
  let s;
  typeof a == "number" ? s = a : s = Bt(e, t).volumeLevel;
  const o = Math.max(0, Math.min(1, s + i));
  return await Bi(e, t, o), o;
}
async function Ia(e, t) {
  if (!e || !t || !e.states[t]) return;
  const a = !!e.states[t].attributes.is_volume_muted, s = t.split(".")[0];
  try {
    s === "media_player" && await e.callService("media_player", "volume_mute", {
      entity_id: t,
      is_volume_muted: !a
    });
  } catch (o) {
    console.error(`[JellyHA] Failed to toggle mute for ${t}:`, o);
  }
}
function fi(e) {
  if (!e || typeof e != "string") return "";
  if (e.startsWith("sensor."))
    return e.replace(/_now_playing.*$/, "");
  if (e.startsWith("media_player.")) {
    const t = e.replace(/^media_player\./, "");
    let i = t;
    return t.includes("_user_") ? i = t.substring(0, t.indexOf("_user_")) : t.includes("_device_") ? i = t.substring(0, t.indexOf("_device_")) : t.includes("_") && (i = t.substring(0, t.lastIndexOf("_"))), `sensor.${i}`;
  }
  return "";
}
function Rt(e) {
  return e ? String(e).replace(/-/g, "").toLowerCase() : "";
}
function be(e, t) {
  return !e || !t ? !1 : e.trim().toLowerCase() === t.trim().toLowerCase();
}
function bi(e, t) {
  if (!e || !t) return !1;
  const i = e.trim().toLowerCase(), a = t.trim().toLowerCase();
  return i === a || i.endsWith(` - ${a}`) || i.endsWith(`: ${a}`) || i.includes(` - ${a}`);
}
function yi(e, t, i) {
  if (!e || !t?.states) return null;
  const a = [];
  i?.default_cast_device && !a.includes(i.default_cast_device) && a.push(i.default_cast_device), i?.default_client_device && !a.includes(i.default_client_device) && a.push(i.default_client_device);
  for (const u of Object.keys(t.states))
    u.startsWith("media_player.jellyha_") && !u.includes("_library_browser") && !u.endsWith("_browser") && !a.includes(u) && a.push(u);
  let s = null;
  const o = Rt(e.id), r = (e.type || "").toLowerCase(), n = r === "episode" || !!(e.series_name && e.name && e.series_name !== e.name && r !== "series"), c = r === "series", h = r === "season";
  for (const u of a) {
    const _ = t.states[u];
    if (!_) continue;
    const m = _.state;
    if (m !== "playing" && m !== "paused" && m !== "buffering")
      continue;
    const g = _.attributes?.media_title || _.attributes?.title, b = _.attributes?.media_series_title || _.attributes?.series_title, y = _.attributes?.item_id || _.attributes?.media_content_id, v = _.attributes?.series_id || _.attributes?.media_series_id, w = _.attributes?.media_season ?? _.attributes?.season, x = _.attributes?.media_episode ?? _.attributes?.episode, k = Rt(y), P = Rt(v);
    let $ = !1;
    if (k && o && k === o)
      $ = !0;
    else if (n)
      if (k && o && k !== o)
        $ = !1;
      else {
        const T = !e.series_name || !b || be(e.series_name, b), C = !!(e.name && (be(g, e.name) || bi(g, e.name))), O = e.season != null && e.episode != null && w != null && x != null && Number(e.season) === Number(w) && Number(e.episode) === Number(x);
        !(e.season != null && w != null && Number(e.season) !== Number(w) || e.episode != null && x != null && Number(e.episode) !== Number(x)) && T && (C || O) && ($ = !0);
      }
    else if (c) {
      const T = !!(P && o && P === o || k && o && k === o), C = !!(e.name && (be(b, e.name) || be(g, e.name)));
      (T || C) && ($ = !0);
    } else if (h) {
      const T = !e.series_name || !b || be(e.series_name, b), C = e.season != null && w != null && Number(e.season) === Number(w), O = !!(e.name && be(g, e.name));
      T && (C || O) && ($ = !0);
    } else
      e.name && (g || b) && ($ = !!(g && (be(g, e.name) || bi(g, e.name)) || b && be(b, e.name)));
    if ($) {
      const T = {
        entityId: u,
        state: m,
        friendlyName: _.attributes?.friendly_name || u
      };
      if (m === "playing")
        return T;
      s || (s = T);
    }
  }
  return s;
}
function vi(e, t) {
  const i = [];
  if (t?.default_cast_device && i.push(t.default_cast_device), t?.default_client_device && !i.includes(t.default_client_device) && i.push(t.default_client_device), e?.states) {
    for (const a of Object.keys(e.states))
      if (a.startsWith("media_player.jellyha_") && !a.includes("_library_browser") && !a.endsWith("_browser") && !i.includes(a)) {
        const s = e.states[a]?.state;
        (s === "playing" || s === "paused" || s === "buffering") && i.push(a);
      }
  }
  return i;
}
async function Ea(e, t, i) {
  if (!e || !t) return;
  const o = !!((e.states?.[t]?.attributes?.supported_features || 0) & 256);
  t.startsWith("media_player.jellyha_") || !!(i?.default_client_device && t === i.default_client_device) || !o ? await e.callService("media_player", "media_stop", { entity_id: t }) : await e.callService("media_player", "turn_off", { entity_id: t });
}
var Ma = Object.defineProperty, za = Object.getOwnPropertyDescriptor, N = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? za(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Ma(t, i, s), s;
};
let D = class extends G {
  constructor() {
    super(...arguments), this._playTargets = [], this._showTargetPicker = !1, this._open = !1, this._confirmDelete = !1, this._viewMode = "default", this._episodes = [], this._selectedSeason = "all", this._touchStartY = 0, this._currentTranslateY = 0, this._isDragging = !1, this._swipeClosingThreshold = 100, this._rowTouchStartX = 0, this._rowTouchStartY = 0, this._portalContainer = null, this._handleKeyDown = (e) => {
      if (e.key === "Escape") {
        if (this._showTargetPicker) {
          this._closeTargetPicker(), e.stopPropagation();
          return;
        }
        if (this._open) {
          this.closeDialog();
          let t = document.activeElement;
          for (; t && t.shadowRoot?.activeElement; )
            t = t.shadowRoot.activeElement;
          t && typeof t.blur == "function" && t.blur();
        }
      }
    }, this.closeDialog = () => {
      this._open = !1, this._confirmDelete = !1, this._showTargetPicker = !1, this._pendingPlayItem = void 0, document.body.style.overflow = "", this.dispatchEvent(new CustomEvent("closed", { bubbles: !0, composed: !0 })), this.requestUpdate();
    }, this._toggleEpisodesView = (e) => {
      e && (e.stopPropagation(), e.preventDefault()), this._viewMode === "default" ? this._fetchEpisodes() : this._viewMode = "default";
    }, this._openTargetPicker = (e) => {
      this._haptic(), typeof document < "u" && document.activeElement instanceof HTMLElement && document.activeElement.blur(), this._pendingPlayItem = e, this._showTargetPicker = !0, this.requestUpdate();
    }, this._closeTargetPicker = () => {
      this._showTargetPicker = !1, this._pendingPlayItem = void 0, typeof document < "u" && document.activeElement instanceof HTMLElement && document.activeElement.blur(), this.requestUpdate();
    }, this._initiatePlay = (e) => {
      if (this._playTargets.length !== 0) {
        if (this._playTargets.length === 1) {
          this._executePlayTarget(this._playTargets[0], e);
          return;
        }
        this._openTargetPicker(e);
      }
    }, this._executePlayTarget = async (e, t) => {
      if (this._haptic("medium"), this._closeTargetPicker(), e.type === "cast") {
        const i = e.device || this._defaultCastDevice;
        if (!i) {
          this.dispatchEvent(new CustomEvent("hass-notification", {
            detail: { message: "No Chromecast device selected. Please configure a cast device in the card editor." },
            bubbles: !0,
            composed: !0
          }));
          return;
        }
        try {
          const a = {
            entity_id: i,
            item_id: t.id,
            subtitle_mode: this._subtitleMode || "auto",
            ...this._subtitleLanguage ? { subtitle_language: this._subtitleLanguage } : {}
          };
          (t.config_entry_id || this._item?.config_entry_id) && (a.config_entry_id = t.config_entry_id || this._item?.config_entry_id), this._serverEntityId && (a.server_entity_id = this._serverEntityId), await this.hass.callService("jellyha", "play_on_chromecast", a), this.closeDialog();
        } catch (a) {
          console.error("Failed to cast", a), this.dispatchEvent(new CustomEvent("hass-notification", {
            detail: { message: "Failed to cast item. Check logs." },
            bubbles: !0,
            composed: !0
          }));
        }
      } else if (e.type === "client") {
        const i = e.device || this._defaultClientDevice;
        if (!i) {
          this.dispatchEvent(new CustomEvent("hass-notification", {
            detail: { message: "No Jellyfin client selected. Please configure a client device in the card editor." },
            bubbles: !0,
            composed: !0
          }));
          return;
        }
        try {
          const a = {
            entity_id: i,
            item_id: t.id,
            ...this._serverEntityId ? { server_entity_id: this._serverEntityId } : {}
          };
          (t.config_entry_id || this._item?.config_entry_id) && (a.config_entry_id = t.config_entry_id || this._item?.config_entry_id), await this.hass.callService("jellyha", "session_play", a), this.closeDialog();
        } catch (a) {
          console.error("Failed to play on Jellyfin client", a);
        }
      } else if (e.type === "script") {
        if (!e.service) {
          console.error("No service specified for script play target", e);
          return;
        }
        try {
          const [i, a] = e.service.includes(".") ? e.service.split(".", 2) : ["script", e.service], s = {
            item_id: t.id,
            name: t.name,
            title: t.name,
            type: t.type,
            series_name: t.series_name,
            series_id: t.series_id,
            season: t.season,
            episode: t.episode,
            year: t.year,
            genres: t.genres,
            rating: t.rating,
            poster_url: t.poster_url,
            backdrop_url: t.backdrop_url,
            path: t.path,
            filepath: t.filepath,
            jellyfin_url: this._getJellyfinUrl(t),
            action_type: "modal",
            ...e.service_data || {}
          };
          this.dispatchEvent(new CustomEvent("jellyha_item_clicked", {
            detail: {
              item: t,
              action: "call-service",
              service: e.service,
              service_data: s
            },
            bubbles: !0,
            composed: !0
          })), await this.hass.callService(i, a, s), this.closeDialog();
        } catch (i) {
          console.error("Failed to execute script", i), this.dispatchEvent(new CustomEvent("hass-notification", {
            detail: { message: `Failed to execute script ${e.service}. Check logs.` },
            bubbles: !0,
            composed: !0
          }));
        }
      } else (e.type === "browser" || e.type === "play-browser") && (this.closeDialog(), await Zt({
        hass: this.hass,
        item: t,
        configEntryId: t.config_entry_id || this._item?.config_entry_id,
        serverEntityId: this._serverEntityId,
        subtitleMode: this._subtitleMode,
        subtitleLanguage: this._subtitleLanguage
      }));
    }, this._handlePlayEpisode = async (e) => {
      this._haptic(), this._initiatePlay(e);
    }, this._handlePlay = async () => {
      this._haptic();
      const e = this._item?.type === "Series" && this._nextUpItem ? this._nextUpItem : this._item;
      e && this._initiatePlay(e);
    }, this._playNextUp = async () => {
      this._haptic(), this._nextUpItem && this._initiatePlay(this._nextUpItem);
    }, this._handleFavorite = async () => {
      if (!this._item) return;
      this._haptic();
      const e = !this._item.is_favorite;
      this._item = { ...this._item, is_favorite: e };
      const t = {
        item_id: this._item.id,
        is_favorite: e
      };
      this._item.config_entry_id && (t.config_entry_id = this._item.config_entry_id), this._serverEntityId && (t.entity_id = this._serverEntityId, t.server_entity_id = this._serverEntityId), await this.hass.callService("jellyha", "update_favorite", t), this.requestUpdate();
    }, this._handleWatched = async () => {
      if (!this._item) return;
      this._haptic();
      const e = !this._item.is_played;
      this._item = { ...this._item, is_played: e };
      const t = {
        item_id: this._item.id,
        is_played: e
      };
      this._item.config_entry_id && (t.config_entry_id = this._item.config_entry_id), this._serverEntityId && (t.entity_id = this._serverEntityId, t.server_entity_id = this._serverEntityId), await this.hass.callService("jellyha", "mark_watched", t), this.requestUpdate();
    }, this._handleDeleteConfirm = async () => {
      if (!this._item) return;
      this._haptic();
      const e = this._item.id, t = {
        item_id: e
      };
      this._item.config_entry_id && (t.config_entry_id = this._item.config_entry_id), this._serverEntityId && (t.entity_id = this._serverEntityId, t.server_entity_id = this._serverEntityId), this.closeDialog();
      try {
        await this.hass.callService("jellyha", "delete_item", t);
      } catch (i) {
        console.error("Failed to delete item", i);
        const a = i instanceof Error ? i.message : i?.message;
        this.dispatchEvent(new CustomEvent("hass-notification", {
          detail: { message: a ? `Failed to delete item: ${a}` : "Failed to delete item. Check logs." },
          bubbles: !0,
          composed: !0
        }));
        return;
      }
      typeof window < "u" && window.dispatchEvent(new CustomEvent("jellyha-item-deleted", {
        detail: { itemId: e }
      }));
    }, this._handleWatchTrailer = () => {
      this._haptic();
      const e = this._item;
      if (!e?.trailer_url) return;
      let t = e.trailer_url.trim();
      !t.startsWith("http://") && !t.startsWith("https://") && (t = "https://" + t);
      let i = "";
      try {
        const a = new URL(t);
        a.hostname.includes("youtube.com") ? a.searchParams.has("v") ? i = a.searchParams.get("v") || "" : a.pathname.startsWith("/embed/") ? i = a.pathname.split("/embed/")[1]?.split("/")[0] || "" : a.pathname.startsWith("/shorts/") && (i = a.pathname.split("/shorts/")[1]?.split("/")[0] || "") : a.hostname.includes("youtu.be") && (i = a.pathname.replace(/^\/+/, "").split("/")[0] || "");
      } catch {
      }
      if (i) {
        const a = navigator.userAgent || navigator.vendor || window.opera;
        if (/android/i.test(a)) {
          he(`vnd.youtube:${i}`, "_blank");
          return;
        }
        he(`https://www.youtube.com/watch?v=${i}`, "_blank");
        return;
      }
      he(t, "_blank");
    }, this._handleMarkEpisodeWatched = async (e) => {
      this._haptic();
      const t = !e.is_played;
      if (this._episodes = this._episodes.map(
        (a) => a.id === e.id ? { ...a, is_played: t, unplayed_count: t ? 0 : 1 } : a
      ), t && this._nextUpItem && e.id === this._nextUpItem.id) {
        const a = this._episodes.findIndex((s) => s.id === e.id);
        a !== -1 && a < this._episodes.length - 1 && (this._nextUpItem = this._episodes[a + 1]);
      } else if (!t && this._nextUpItem && e.id !== this._nextUpItem.id) {
        const a = this._episodes.findIndex((o) => o.id === e.id), s = this._episodes.findIndex((o) => o.id === this._nextUpItem.id);
        a !== -1 && s !== -1 && a < s && (this._nextUpItem = this._episodes[a]);
      }
      this.requestUpdate();
      const i = {
        item_id: e.id,
        is_played: t
      };
      (e.config_entry_id || this._item?.config_entry_id) && (i.config_entry_id = e.config_entry_id || this._item?.config_entry_id), this._serverEntityId && (i.entity_id = this._serverEntityId, i.server_entity_id = this._serverEntityId), await this.hass.callService("jellyha", "mark_watched", i);
    }, this._handleModalTouchStart = (e) => {
      const t = e.target, i = this._getScrollParent(t);
      i && i.scrollTop > 0 || (this._touchStartY = e.touches[0].clientY, this._isDragging = !0);
    }, this._handleModalTouchMove = (e) => {
      if (!this._isDragging) return;
      const t = e.touches[0].clientY - this._touchStartY;
      t > 0 ? (e.cancelable && e.preventDefault(), this._currentTranslateY = t) : this._isDragging = !1;
    }, this._handleModalTouchEnd = (e) => {
      this._isDragging && (this._isDragging = !1, this._currentTranslateY > this._swipeClosingThreshold ? (this.closeDialog(), setTimeout(() => {
        this._currentTranslateY = 0;
      }, 300)) : this._currentTranslateY = 0);
    };
  }
  connectedCallback() {
    super.connectedCallback(), this._portalContainer = document.createElement("div"), this._portalContainer.id = "jellyha-modal-portal", document.body.appendChild(this._portalContainer), window.addEventListener("keydown", this._handleKeyDown);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), window.removeEventListener("keydown", this._handleKeyDown), this._portalContainer && (this._portalContainer.remove(), this._portalContainer = null), document.body.style.overflow = "";
  }
  async showDialog(e) {
    this._item = e.item, this.hass = e.hass, this._defaultCastDevice = e.defaultCastDevice, this._defaultClientDevice = e.defaultClientDevice, this._serverEntityId = e.serverEntityId, this._subtitleMode = e.subtitleMode, this._subtitleLanguage = e.subtitleLanguage, this._playTargets = e.playTargets || [], this._showEntityName = e.showEntityName, this._showTargetPicker = !1, this._pendingPlayItem = void 0, this._open = !0, this._nextUpItem = void 0, this._viewMode = "default", this._episodes = [], this._selectedSeason = "all", document.body.style.overflow = "hidden", this._item.type === "Series" && this._fetchNextUp(this._item), this._fetchFullDetails(this._item.id), await this.updateComplete;
  }
  async _fetchFullDetails(e) {
    try {
      const t = await this.hass.callWS({
        type: "call_service",
        domain: "jellyha",
        service: "get_item",
        service_data: {
          item_id: e,
          entity_id: this._serverEntityId,
          server_entity_id: this._serverEntityId,
          config_entry_id: this._item?.config_entry_id
        },
        return_response: !0
      }), i = t?.response || t?.service_response || t;
      i && i.item && (this._item = { ...this._item, ...i.item }, this.requestUpdate());
    } catch (t) {
      console.warn("Failed to fetch full item details:", JSON.stringify(t, null, 2));
    }
  }
  async _fetchNextUp(e) {
    const t = Object.keys(this.hass.states).filter(
      (a) => (this.hass.states[a].attributes.integration === "jellyha" || a.startsWith("sensor.jellyha_")) && this.hass.states[a].attributes.entry_id
    ), i = this._serverEntityId || (t.length > 0 ? t[0] : "sensor.jellyha_library");
    try {
      const a = await this.hass.callWS({
        type: "jellyha/get_next_up",
        entity_id: i,
        server_entity_id: this._serverEntityId,
        ...this._item?.config_entry_id ? { config_entry_id: this._item.config_entry_id } : {},
        series_id: e.id
      });
      a && a.item && (this._nextUpItem = a.item);
    } catch (a) {
      console.warn("Failed to fetch Next Up:", a);
    }
  }
  async _fetchEpisodes() {
    if (!this._item || this._item.type !== "Series") return;
    const e = Object.keys(this.hass.states).filter(
      (i) => (this.hass.states[i].attributes.integration === "jellyha" || i.startsWith("sensor.jellyha_")) && this.hass.states[i].attributes.entry_id
    ), t = this._serverEntityId || (e.length > 0 ? e[0] : "sensor.jellyha_library");
    try {
      this._viewMode = "episodes", this.requestUpdate();
      let i = null;
      try {
        i = await this.hass.callWS({
          type: "jellyha/get_episodes",
          entity_id: t,
          server_entity_id: this._serverEntityId,
          ...this._item?.config_entry_id ? { config_entry_id: this._item.config_entry_id } : {},
          series_id: this._item.id
        });
      } catch {
        const s = this._nextUpItem?.season || 1;
        i = await this.hass.callWS({
          type: "jellyha/get_episodes",
          entity_id: t,
          server_entity_id: this._serverEntityId,
          ...this._item?.config_entry_id ? { config_entry_id: this._item.config_entry_id } : {},
          series_id: this._item.id,
          season: s
        });
      }
      i && i.items ? this._episodes = i.items : this._episodes = [], this.requestUpdate();
    } catch (i) {
      console.warn("Failed to fetch episodes:", i), this._episodes = [], this.requestUpdate();
    }
  }
  updated() {
    if (this._portalContainer) {
      Ie(this._renderDialogContent(), this._portalContainer);
      const e = this._portalContainer.querySelector(".jellyha-modal-surface");
      e && (e.removeEventListener("touchstart", this._handleModalTouchStart), e.removeEventListener("touchmove", this._handleModalTouchMove), e.removeEventListener("touchend", this._handleModalTouchEnd), e.addEventListener("touchstart", this._handleModalTouchStart, { passive: !0 }), e.addEventListener("touchmove", this._handleModalTouchMove, { passive: !1 }), e.addEventListener("touchend", this._handleModalTouchEnd, { passive: !0 }));
    }
  }
  render() {
    return l``;
  }
  _getPortalStyles() {
    return l`
        <style>
            .jellyha-modal-scrim {
                position: fixed;
                top: 0;
                left: 0;
                right: 0;
                bottom: 0;
                z-index: 99999;
                background: ${Yt};
                backdrop-filter: ${Ve};
                -webkit-backdrop-filter: ${Ve};
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 16px;
                box-sizing: border-box;
                animation: jellyhaFadeIn 0.2s ease-out;
            }

            @keyframes jellyhaFadeIn {
                from { opacity: 0; }
                to { opacity: 1; }
            }

            @keyframes jellyhaSlideUp {
                from { transform: scale(0.96) translateY(16px); opacity: 0; }
                to { transform: scale(1) translateY(0); opacity: 1; }
            }

            .jellyha-modal-surface {
                position: relative;
                display: flex;
                flex-direction: column;
                transform-origin: center center;
                will-change: transform;
                background: ${zi};
                color: #ffffff;
                box-sizing: border-box;
                border-radius: ${Di};
                border: ${Kt};
                box-shadow: ${Xt};
                width: min(840px, 94vw);
                max-height: min(90vh, 880px);
                overscroll-behavior-y: contain;
                scrollbar-width: none; 
                -ms-overflow-style: none; 
                overflow: hidden;
                animation: jellyhaSlideUp 0.25s cubic-bezier(0.16, 1, 0.3, 1);
            }

            .jellyha-modal-surface::-webkit-scrollbar {
                display: none; 
                width: 0px !important;
                height: 0px !important;
                background: transparent;
            }

            /* Top-Right Circular Close Button */
            .modal-close-btn {
                position: absolute;
                top: 16px;
                right: 16px;
                z-index: 20;
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 50%;
                width: 38px;
                height: 38px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                color: #ffffff;
                transition: all 0.2s ease;
                padding: 0;
            }
            .modal-close-btn:hover {
                background: rgba(255, 255, 255, 0.25);
                border-color: rgba(255, 255, 255, 0.4);
                transform: scale(1.08);
            }
            .modal-close-btn ha-icon {
                --mdc-icon-size: 20px;
            }

            /* Backdrop Hero Fanart */
            .backdrop-hero {
                position: absolute;
                top: 0;
                left: 0;
                right: 0;
                height: 320px;
                pointer-events: none;
                overflow: hidden;
                mask-image: linear-gradient(to bottom, rgba(0,0,0,1) 0%, rgba(0,0,0,0.65) 50%, rgba(0,0,0,0) 100%);
                -webkit-mask-image: linear-gradient(to bottom, rgba(0,0,0,1) 0%, rgba(0,0,0,0.65) 50%, rgba(0,0,0,0) 100%);
                z-index: 0;
            }

            .backdrop-img {
                width: 100%;
                height: 100%;
                object-fit: cover;
                object-position: center 25%;
                opacity: 0.35;
                filter: saturate(1.2) brightness(0.9);
            }

            /* Inner Layouts (Default View) */
            .default-layout {
                position: relative;
                z-index: 1;
                display: block;
                overflow-y: auto;
                height: 100%;
                width: 100%;
                box-sizing: border-box;
                scrollbar-width: thin; 
                scrollbar-color: rgba(255, 255, 255, 0.2) transparent;
            }
            .default-layout::-webkit-scrollbar {
                display: block;
                width: 6px !important;
                height: 6px !important;
            }
            .default-layout::-webkit-scrollbar-thumb {
                background: rgba(255, 255, 255, 0.2);
                border-radius: 3px;
            }
            .default-layout::-webkit-scrollbar-track {
                background: transparent;
            }

            /* Desktop Grid */
            @media (min-width: 601px) {
                .default-layout {
                    display: grid;
                    grid-template-columns: 240px 1fr;
                    gap: 28px;
                    padding: 28px;
                    overflow-y: auto; 
                }
                .poster-col {
                    width: 240px;
                }
            }

            @media (max-width: 600px) {
                .default-layout {
                    display: flex;
                    flex-direction: column;
                    gap: 20px;
                    padding: 20px;
                }
                .poster-col {
                    max-width: 240px;
                    margin: 0 auto;
                    width: 100%;
                }
            }

            .poster-col {
                display: flex;
                flex-direction: column;
                gap: 14px;
                position: relative;
                z-index: 1;
            }

            .poster-img {
                width: 100%;
                aspect-ratio: 2/3;
                object-fit: cover;
                border-radius: 14px;
                box-shadow: 0 10px 30px rgba(0, 0, 0, 0.6);
                border: 1px solid rgba(255, 255, 255, 0.12);
            }

            .poster-actions {
                display: flex;
                flex-direction: column;
                gap: 10px;
                width: 100%;
            }

            .primary-play-btn {
                display: flex;
                align-items: center;
                justify-content: center;
                gap: 8px;
                width: 100%;
                padding: 11px 16px;
                box-sizing: border-box;
                background: rgba(3, 169, 244, 0.15);
                color: #ffffff;
                border: 1px solid rgba(3, 169, 244, 0.35);
                border-radius: 24px;
                font-size: 0.95rem;
                font-weight: 600;
                cursor: pointer;
                box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                transition: all 0.2s ease;
                outline: none;
                -webkit-tap-highlight-color: transparent;
            }
            .primary-play-btn:focus,
            .primary-play-btn:focus-visible,
            button:focus,
            button:focus-visible {
                outline: none;
            }
            .primary-play-btn ha-icon {
                --mdc-icon-size: 20px;
                color: #03a9f4;
                transition: color 0.2s ease;
            }
            .primary-play-btn:hover {
                background: rgba(3, 169, 244, 0.28);
                color: #ffffff;
                border-color: rgba(3, 169, 244, 0.6);
                box-shadow: 0 6px 20px rgba(0, 0, 0, 0.35), 0 0 16px rgba(3, 169, 244, 0.3);
                transform: translateY(-1px);
            }
            .primary-play-btn:hover ha-icon {
                color: #ffffff;
            }
            .primary-play-btn:active {
                transform: scale(0.98);
            }

            .actions-icon-row {
                display: flex;
                flex-wrap: wrap;
                gap: 6px;
                justify-content: center;
                align-items: center;
                width: 100%;
            }

            .action-btn {
                display: flex;
                align-items: center;
                justify-content: center;
                border-radius: 50%;
                border: 1px solid rgba(255, 255, 255, 0.16);
                cursor: pointer;
                background: rgba(255, 255, 255, 0.08);
                color: #d0d4e0;
                width: 34px;
                height: 34px;
                padding: 0;
                box-sizing: border-box;
                text-decoration: none;
                transition: all 0.2s ease;
            }
            .action-btn:hover {
                background: rgba(255, 255, 255, 0.2);
                color: #ffffff;
                border-color: rgba(255, 255, 255, 0.35);
                transform: translateY(-1px);
            }
            .action-btn.active {
                color: #03a9f4;
                border-color: #03a9f4;
                background: rgba(3, 169, 244, 0.2);
            }
            .action-btn.favorite-btn.active {
                color: #ff5252;
                border-color: #ff5252;
                background: rgba(255, 82, 82, 0.2);
            }
            .action-btn ha-icon {
                --mdc-icon-size: 18px;
            }

            .btn-danger {
                color: #ff5252;
                border-color: rgba(255, 82, 82, 0.35);
            }
            .btn-danger:hover {
                background: rgba(255, 82, 82, 0.25);
                border-color: #ff5252;
            }

            .confirmation-box {
                display: flex;
                gap: 8px;
                align-items: center;
                justify-content: center;
                width: 100%;
                background: rgba(255, 82, 82, 0.15);
                border: 1px solid rgba(255, 82, 82, 0.35);
                border-radius: 12px;
                padding: 8px;
                box-sizing: border-box;
                font-size: 0.85rem;
                color: #ffffff;
            }
            .confirm-btn {
                background: rgba(255, 255, 255, 0.12);
                border: none;
                cursor: pointer;
                color: #ffffff;
                font-weight: 600;
                padding: 5px 12px;
                border-radius: 6px;
                transition: background 0.2s;
            }
            .confirm-btn:hover {
                 background: rgba(255, 255, 255, 0.22);
            }
            .confirm-yes {
                background: #e53935;
                color: #ffffff;
            }
            .confirm-yes:hover {
                background: #d32f2f;
            }

            .details-col {
                display: flex;
                flex-direction: column;
                gap: 16px;
                position: relative;
                z-index: 1;
                min-width: 0;
            }

            .header-group {
                padding-right: 52px;
            }

            .header-group h1 {
                margin: 0;
                font-size: 2.1rem;
                font-weight: 700;
                line-height: 1.2;
                color: #ffffff;
                letter-spacing: -0.5px;
            }

            .header-sub {
                display: flex;
                flex-wrap: wrap;
                gap: 10px;
                align-items: center;
                margin-top: 8px;
                color: #9ea4b5;
                font-size: 0.95rem;
            }

            .badge {
                padding: 3px 8px;
                border-radius: 6px;
                background: rgba(255, 255, 255, 0.1);
                color: #ffffff;
                font-size: 0.8rem;
                font-weight: 600;
                text-transform: uppercase;
                letter-spacing: 0.4px;
                border: 1px solid rgba(255, 255, 255, 0.15);
            }

            .stats-row {
                display: flex;
                flex-wrap: wrap;
                gap: 10px;
                padding: 2px 0;
            }

            .stat-item {
                display: inline-flex;
                gap: 6px;
                align-items: center;
                border: 1px solid rgba(255, 255, 255, 0.14);
                background: rgba(255, 255, 255, 0.07);
                border-radius: 18px;
                padding: 5px 14px;
                font-size: 0.9rem;
                font-weight: 500;
                color: #e2e4ea;
            }
            .stat-item ha-icon {
                --mdc-icon-size: 16px;
            }

            .description {
                font-size: 0.95rem;
                line-height: 1.65;
                color: #c4c8d4;
                white-space: pre-wrap;
            }

            .genres-list {
                display: flex;
                flex-wrap: wrap;
                gap: 8px;
            }

            .genre-tag {
                background: rgba(3, 169, 244, 0.15);
                color: #4fc3f7;
                padding: 4px 12px;
                border-radius: 14px;
                font-size: 0.8rem;
                font-weight: 500;
                border: 1px solid rgba(3, 169, 244, 0.3);
            }

            .divider {
                height: 1px;
                background: rgba(255, 255, 255, 0.1);
                margin: 4px 0;
            }

            .tech-specs-row {
                display: flex;
                flex-wrap: wrap;
                gap: 8px;
                align-items: center;
                margin-top: 2px;
            }

            .tech-chip {
                display: inline-flex;
                align-items: center;
                gap: 5px;
                background: rgba(255, 255, 255, 0.08);
                border: 1px solid rgba(255, 255, 255, 0.16);
                border-radius: 6px;
                padding: 4px 10px;
                font-size: 0.75rem;
                font-weight: 600;
                letter-spacing: 0.6px;
                color: #c0c5d4;
                text-transform: uppercase;
            }
            .tech-chip ha-icon {
                --mdc-icon-size: 14px;
                color: #9ea4b5;
            }
            .tech-chip-hdr {
                background: rgba(255, 180, 0, 0.12);
                border-color: rgba(255, 195, 0, 0.35);
                color: #ffca28;
            }
            .tech-chip-hdr ha-icon {
                color: #ffca28;
            }

            /* Next Up Modern Card */
            .next-up-card {
                background: rgba(255, 255, 255, 0.06);
                border: 1px solid rgba(255, 255, 255, 0.14);
                border-radius: 16px;
                padding: 12px 16px;
                display: flex;
                gap: 16px;
                align-items: center;
                cursor: pointer;
                transition: all 0.2s ease;
                position: relative;
                overflow: hidden;
                width: 100%;
                box-sizing: border-box;
            }
            .next-up-card:hover {
                background: rgba(255, 255, 255, 0.1);
                border-color: rgba(255, 255, 255, 0.28);
                transform: translateY(-1px);
            }
            .next-up-card:active {
                transform: scale(0.99);
            }
            .next-up-thumb-wrap {
                position: relative;
                width: 140px;
                flex-shrink: 0;
                aspect-ratio: 16/9;
                border-radius: 10px;
                overflow: hidden;
                background: rgba(0, 0, 0, 0.5);
                border: 1px solid rgba(255, 255, 255, 0.12);
            }
            .next-up-thumb {
                width: 100%;
                height: 100%;
                object-fit: cover;
                display: block;
                transition: transform 0.25s ease;
            }
            .next-up-card:hover .next-up-thumb {
                transform: scale(1.015);
            }
            .next-up-play-overlay {
                position: absolute;
                inset: 0;
                background: rgba(0, 0, 0, 0.2);
                display: flex;
                align-items: center;
                justify-content: center;
                opacity: 0;
                transition: opacity 0.2s ease;
                pointer-events: none;
            }
            .next-up-card:hover .next-up-play-overlay {
                opacity: 1;
            }
            .next-up-play-overlay ha-icon {
                --mdc-icon-size: 28px;
                color: #ffffff;
                filter: drop-shadow(0 2px 6px rgba(0, 0, 0, 0.7));
                transition: transform 0.2s ease;
            }
            .next-up-card:hover .next-up-play-overlay ha-icon {
                transform: scale(1.03);
            }
            .next-up-info {
                flex: 1;
                min-width: 0;
                display: flex;
                flex-direction: column;
                gap: 4px;
            }
            .next-up-header-row {
                display: flex;
                align-items: center;
                gap: 8px;
            }
            .next-up-badge {
                font-size: 0.7rem;
                font-weight: 700;
                letter-spacing: 0.5px;
                color: #03a9f4;
                background: rgba(3, 169, 244, 0.16);
                padding: 2px 7px;
                border-radius: 4px;
                border: 1px solid rgba(3, 169, 244, 0.25);
            }
            .next-up-ep-code {
                font-size: 0.92rem;
                font-weight: 600;
                color: rgba(255, 255, 255, 0.65);
                letter-spacing: 0.3px;
                line-height: 1;
            }
            .next-up-title {
                margin: 0;
                font-size: 1.15rem;
                font-weight: 600;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }
            .next-up-sub {
                display: flex;
                align-items: center;
                gap: 8px;
                font-size: 0.85rem;
                color: #9ea4b5;
            }
            .next-up-rating {
                display: inline-flex;
                align-items: center;
                gap: 3px;
                color: #FBC02D;
            }
            .next-up-rating ha-icon {
                --mdc-icon-size: 14px;
            }
            .next-up-cast-btn {
                background: rgba(3, 169, 244, 0.15);
                color: #03a9f4;
                border: 1px solid rgba(3, 169, 244, 0.3);
                border-radius: 50%;
                width: 42px;
                height: 42px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                flex-shrink: 0;
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                transition: all 0.2s ease;
                padding: 0;
            }
            .next-up-cast-btn:hover {
                background: rgba(3, 169, 244, 0.28);
                border-color: rgba(3, 169, 244, 0.6);
                color: #ffffff;
                box-shadow: 0 4px 16px rgba(0, 0, 0, 0.3), 0 0 12px rgba(3, 169, 244, 0.3);
                transform: scale(1.05);
            }
            .next-up-cast-btn:active {
                transform: scale(0.96);
            }
            .next-up-cast-btn ha-icon {
                --mdc-icon-size: 20px;
            }

            /* Episodes View specific */
            .jellyha-modal-surface.episodes {
                overflow: hidden !important; 
                padding: 16px 20px 24px 20px;
                max-height: min(90vh, 880px);
                box-sizing: border-box;
            }
            .jellyha-modal-surface.episodes .modal-close-btn {
                top: 16px;
                right: 20px;
            }

            .episodes-container {
                display: flex;
                flex-direction: column;
                height: 100%;
                min-height: 0;
                overflow: visible;
                position: relative;
                z-index: 1;
            }

            /* Episode List Styles */
            .episodes-header {
                 display: flex;
                 align-items: center;
                 gap: 14px;
                 margin-bottom: 18px;
                 padding-right: 56px;
                 padding-top: 4px;
                 padding-bottom: 4px;
                 margin-top: -4px;
            }
            .back-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                color: #ffffff;
                cursor: pointer;
                width: 38px;
                height: 38px;
                border-radius: 50%;
                display: flex;
                align-items: center;
                justify-content: center;
                padding: 0;
                transition: all 0.2s ease;
                flex-shrink: 0;
            }
            .back-btn:hover {
                background: rgba(255, 255, 255, 0.25);
                border-color: rgba(255, 255, 255, 0.4);
                transform: scale(1.08);
            }
            .back-btn ha-icon {
                --mdc-icon-size: 20px;
            }
            .episodes-title {
                margin: 0;
                font-size: 1.6rem;
                font-weight: 700;
                color: #ffffff;
            }
            .season-selector {
                display: flex;
                gap: 8px;
                margin-bottom: 16px;
                overflow-x: auto;
                padding-bottom: 4px;
                scrollbar-width: none;
            }
            .season-selector::-webkit-scrollbar {
                display: none;
            }
            .season-tab {
                background: rgba(255, 255, 255, 0.08);
                border: 1px solid rgba(255, 255, 255, 0.15);
                color: rgba(255, 255, 255, 0.8);
                padding: 6px 14px;
                border-radius: 20px;
                cursor: pointer;
                font-size: 0.85rem;
                font-weight: 500;
                transition: all 0.2s ease;
                white-space: nowrap;
            }
            .season-tab:hover {
                background: rgba(255, 255, 255, 0.15);
                color: #ffffff;
            }
            .season-tab.active {
                background: var(--primary-color, #03a9f4);
                border-color: var(--primary-color, #03a9f4);
                color: #ffffff;
                font-weight: 600;
            }
            .season-tab:active {
                transform: scale(0.95);
            }
            .episodes-list {
                display: flex;
                flex-direction: column;
                gap: 12px;
                overflow-y: auto;
                flex: 1;
                min-height: 0;
                padding: 6px 4px 12px 0;
                margin-top: -6px;
                scrollbar-width: thin; 
                scrollbar-color: rgba(255, 255, 255, 0.2) transparent;
            }
            .episodes-list::-webkit-scrollbar {
                display: block;
                width: 6px !important;
                height: 6px !important;
            }
            .episodes-list::-webkit-scrollbar-thumb {
                background: rgba(255, 255, 255, 0.2);
                border-radius: 3px;
            }
            .episodes-list::-webkit-scrollbar-track {
                background: transparent;
            }
            .episode-row {
                display: flex;
                gap: 16px;
                padding: 12px 16px;
                background: rgba(255, 255, 255, 0.04);
                border: 1px solid rgba(255, 255, 255, 0.08);
                border-radius: 14px;
                align-items: center;
                transition: all 0.2s ease;
                cursor: pointer;
                user-select: none;
                -webkit-user-select: none;
                -webkit-tap-highlight-color: transparent;
            }
            .episode-row:hover {
                background: rgba(255, 255, 255, 0.09);
                border-color: rgba(255, 255, 255, 0.2);
                transform: translateY(-1px);
            }
            .episode-row:active,
            .episode-row.active-press {
                transform: scale(0.99);
            }
            .episode-row.next-up-highlight {
                background: rgba(3, 169, 244, 0.12);
                border-color: rgba(3, 169, 244, 0.25);
            }
            .episode-row.next-up-highlight:hover {
                background: rgba(3, 169, 244, 0.18);
                border-color: rgba(3, 169, 244, 0.35);
                transform: translateY(-1px);
            }
            .episode-row.next-up-highlight:active,
            .episode-row.next-up-highlight.active-press {
                transform: scale(0.99);
            }
            .episode-thumb-wrap {
                position: relative;
                width: 120px;
                aspect-ratio: 16/9;
                border-radius: 8px;
                overflow: hidden;
                flex-shrink: 0; 
                background: rgba(0, 0, 0, 0.5);
                border: 1px solid rgba(255, 255, 255, 0.12);
            }
            .episode-thumb {
                width: 100%;
                height: 100%;
                object-fit: cover;
                display: block;
                transition: transform 0.25s ease;
            }
            .episode-play-overlay {
                position: absolute;
                inset: 0;
                background: rgba(0, 0, 0, 0.2);
                display: flex;
                align-items: center;
                justify-content: center;
                opacity: 0;
                transition: opacity 0.2s ease;
                pointer-events: none;
            }
            .episode-row:hover .episode-play-overlay {
                opacity: 1;
            }
            .episode-row:hover .episode-thumb {
                transform: scale(1.015);
            }
            .episode-play-overlay ha-icon {
                --mdc-icon-size: 28px;
                color: #ffffff;
                filter: drop-shadow(0 2px 6px rgba(0, 0, 0, 0.6));
                transition: transform 0.2s ease;
            }
            .episode-row:hover .episode-play-overlay ha-icon {
                transform: scale(1.03);
            }
            .episode-content {
                flex: 1;
                min-width: 0;
                display: flex;
                flex-direction: column;
                justify-content: center;
                gap: 4px;
            }
            .episode-header-line {
                display: flex;
                align-items: center;
                gap: 8px;
                line-height: 1;
            }
            .episode-number {
                font-size: 0.82rem;
                font-weight: 600;
                color: rgba(255, 255, 255, 0.65);
                letter-spacing: 0.3px;
                text-transform: uppercase;
            }
            .next-up-badge {
                font-size: 0.65rem;
                font-weight: 700;
                background: var(--primary-color, #03a9f4);
                color: #ffffff;
                padding: 2px 6px;
                border-radius: 4px;
                letter-spacing: 0.5px;
                white-space: nowrap;
                line-height: 1.2;
            }
            .episode-title {
                margin: 0;
                font-size: 1rem;
                font-weight: 600;
                line-height: 1.3;
                color: #ffffff;
                overflow: hidden;
                text-overflow: ellipsis;
                white-space: nowrap;
            }
            .episode-meta {
                font-size: 0.82rem;
                color: #9ea4b5;
                display: flex;
                align-items: center;
                gap: 6px;
                line-height: 1.2;
            }
            .episode-meta .meta-dot {
                color: rgba(255, 255, 255, 0.35);
                font-size: 0.8rem;
            }
            .episode-rating {
                display: inline-flex;
                align-items: center;
                gap: 4px;
            }
            .episode-rating ha-icon {
                --mdc-icon-size: 13px;
                color: #FBC02D;
                transform: translateY(-1px);
            }
            .episode-actions {
                display: flex;
                gap: 8px;
                align-items: center;
                flex-shrink: 0;
                margin-left: auto;
            }
            .play-episode-btn {
                background: rgba(255, 255, 255, 0.08);
                border: 1px solid rgba(255, 255, 255, 0.15);
                color: #03a9f4;
                border-radius: 50%;
                width: 34px;
                height: 34px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                transition: all 0.2s;
                padding: 0;
            }
            .play-episode-btn:hover {
                background: rgba(3, 169, 244, 0.25);
                border-color: rgba(3, 169, 244, 0.5);
                color: #ffffff;
                transform: scale(1.08);
            }
            .play-episode-btn:active {
                transform: scale(0.92);
            }
            .play-episode-btn ha-icon {
                --mdc-icon-size: 18px;
            }
            .watched-btn {
                color: #9ea4b5;
            }
            .watched-btn.active {
                color: #03a9f4;
                background: rgba(3, 169, 244, 0.2);
                border-color: #03a9f4;
            }

            /* Target Picker Action Sheet Overlay */
            .target-picker-overlay {
                position: absolute;
                inset: 0;
                background: rgba(0, 0, 0, 0.45);
                backdrop-filter: blur(3px);
                -webkit-backdrop-filter: blur(3px);
                display: flex;
                align-items: center;
                justify-content: center;
                z-index: 60;
                padding: 20px;
                box-sizing: border-box;
                border-radius: 28px;
                animation: targetPickerFadeIn 0.2s ease-out;
            }
            @keyframes targetPickerFadeIn {
                from { opacity: 0; }
                to { opacity: 1; }
            }
            .target-picker-card {
                background: #181b28;
                border: var(--ha-card-border, var(--ha-card-border-width, 1px) solid var(--ha-card-border-color, var(--divider-color, rgba(255, 255, 255, 0.14))));
                border-radius: 20px;
                width: 100%;
                max-width: 360px;
                box-shadow: 0 20px 48px rgba(0, 0, 0, 0.7);
                padding: 20px;
                box-sizing: border-box;
                display: flex;
                flex-direction: column;
                gap: 14px;
                animation: targetPickerScaleUp 0.2s cubic-bezier(0.16, 1, 0.3, 1);
            }
            @keyframes targetPickerScaleUp {
                from { transform: scale(0.92); opacity: 0; }
                to { transform: scale(1); opacity: 1; }
            }
            .target-picker-header {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 12px;
            }
            .target-picker-title-wrap {
                display: flex;
                flex-direction: column;
                gap: 2px;
                overflow: hidden;
            }
            .target-picker-title {
                font-size: 1.05rem;
                font-weight: 700;
                color: #ffffff;
                letter-spacing: 0.3px;
            }
            .target-picker-item-name {
                font-size: 0.8rem;
                color: rgba(255, 255, 255, 0.6);
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }
            .target-picker-close-btn {
                background: rgba(255, 255, 255, 0.1);
                backdrop-filter: blur(8px);
                -webkit-backdrop-filter: blur(8px);
                border: 1px solid rgba(255, 255, 255, 0.2);
                border-radius: 50%;
                width: 34px;
                height: 34px;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
                color: #ffffff;
                transition: all 0.2s ease;
                padding: 0;
                flex-shrink: 0;
            }
            .target-picker-close-btn:hover {
                background: rgba(255, 255, 255, 0.25);
                border-color: rgba(255, 255, 255, 0.4);
                transform: scale(1.08);
            }
            .target-picker-close-btn ha-icon {
                --mdc-icon-size: 18px;
            }
            .target-picker-list {
                display: flex;
                flex-direction: column;
                gap: 8px;
                max-height: 280px;
                overflow-y: auto;
                padding: 4px;
                margin: -4px;
                scrollbar-width: thin;
                scrollbar-color: rgba(255, 255, 255, 0.2) transparent;
            }
            .target-option-btn {
                display: flex;
                align-items: center;
                gap: 12px;
                padding: 12px 14px;
                border-radius: 12px;
                background: rgba(255, 255, 255, 0.05);
                border: 1px solid rgba(255, 255, 255, 0.09);
                color: #ffffff;
                cursor: pointer;
                text-align: left;
                transition: all 0.2s ease;
                box-sizing: border-box;
                width: 100%;
            }
            .target-option-btn:hover {
                background: rgba(2, 136, 209, 0.22);
                border-color: rgba(2, 136, 209, 0.55);
                transform: translateY(-1px);
            }
            .target-option-btn:active {
                transform: scale(0.98);
            }
            .target-icon-badge {
                display: flex;
                align-items: center;
                justify-content: center;
                width: 38px;
                height: 38px;
                border-radius: 10px;
                background: rgba(2, 136, 209, 0.25);
                color: #29b6f6;
                flex-shrink: 0;
            }
            .target-icon-badge ha-icon {
                --mdc-icon-size: 22px;
            }
            .target-info {
                display: flex;
                flex-direction: column;
                justify-content: center;
                gap: 2px;
                flex: 1;
                overflow: hidden;
            }
            .target-name {
                font-size: 0.95rem;
                font-weight: 600;
                color: #ffffff;
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }
            .target-detail {
                font-size: 0.75rem;
                color: rgba(255, 255, 255, 0.5);
                white-space: nowrap;
                overflow: hidden;
                text-overflow: ellipsis;
            }
            .target-chevron {
                --mdc-icon-size: 18px;
                color: rgba(255, 255, 255, 0.35);
                flex-shrink: 0;
            }
            .target-picker-cancel-btn {
                width: 100%;
                padding: 10px;
                border-radius: 10px;
                background: transparent;
                border: 1px solid rgba(255, 255, 255, 0.15);
                color: rgba(255, 255, 255, 0.8);
                font-size: 0.9rem;
                font-weight: 600;
                cursor: pointer;
                transition: all 0.2s;
                box-sizing: border-box;
            }
            .target-picker-cancel-btn:hover {
                background: rgba(255, 255, 255, 0.08);
                color: #ffffff;
            }
        </style>
        `;
  }
  _renderDialogContent() {
    return !this._open || !this._item ? l`` : l`
            ${this._getPortalStyles()}
            <div class="jellyha-modal-scrim" @click=${this.closeDialog}>
                <div 
                    class="jellyha-modal-surface ${this._viewMode}" 
                    @click=${(e) => e.stopPropagation()}
                    style="${this._isDragging || this._currentTranslateY > 0 ? `transform: translateY(${this._currentTranslateY}px); transition: ${this._isDragging ? "none" : "transform 0.3s ease-out"}` : ""}"
                >
                    <button class="modal-close-btn" @click=${this.closeDialog} aria-label="Close" title="Close">
                        <ha-icon icon="mdi:close"></ha-icon>
                    </button>
                    ${(() => {
      const e = this._item.backdrop_url || (this._item.type === "Episode" ? this._item.series_poster_url || this._item.poster_url : this._item.poster_url);
      return e ? l`
                            <div class="backdrop-hero">
                                <img class="backdrop-img" src="${e}" alt="" />
                            </div>
                        ` : p;
    })()}
                    ${this._viewMode === "episodes" ? this._renderEpisodesContent() : this._renderDefaultContent()}
                    ${this._renderTargetPickerOverlay()}
                </div>
            </div>
        `;
  }
  _renderDefaultContent() {
    if (!this._item) return l``;
    const e = this._item, t = e.type === "Series", i = e.year || (e.date_added ? new Date(e.date_added).getFullYear() : ""), a = t && this._nextUpItem ? this._nextUpItem : e;
    return l`
        <div class="default-layout">
            <div class="poster-col">
                <img class="poster-img" src="${e.poster_url}" alt="${e.name}" />

                <div class="poster-actions">
                    ${this._confirmDelete ? l`
                            <div class="confirmation-box">
                                <span>Delete item?</span>
                                <button class="confirm-btn confirm-yes" @click=${this._handleDeleteConfirm}>Yes</button>
                                <button class="confirm-btn" @click=${() => this._confirmDelete = !1}>No</button>
                            </div>
                        ` : l`
                            <!-- Primary Play Button -->
                            ${this._renderPrimaryPlayButton(a)}

                            <!-- Secondary Action Icons Toolbar -->
                            <div class="actions-icon-row">
                                ${t ? l`
                                    <button class="action-btn" @click=${(s) => {
      this._haptic(), this._toggleEpisodesView(s);
    }} title="View All Episodes" type="button">
                                        <ha-icon icon="mdi:format-list-bulleted"></ha-icon>
                                    </button>
                                ` : p}

                                ${e.trailer_url ? l`
                                    <button class="action-btn" @click=${this._handleWatchTrailer} title="Watch Trailer">
                                        <ha-icon icon="mdi:filmstrip"></ha-icon>
                                    </button>
                                ` : p}

                                <button class="action-btn ${e.is_played ? "active" : ""}" @click=${this._handleWatched} title="${e.is_played ? "Mark Unwatched" : "Mark Watched"}">
                                    <ha-icon icon="mdi:check"></ha-icon>
                                </button>

                                <button class="action-btn favorite-btn ${e.is_favorite ? "active" : ""}" @click=${this._handleFavorite} title="${e.is_favorite ? "Remove Favorite" : "Add to Favorites"}">
                                    <ha-icon icon="${e.is_favorite ? "mdi:heart" : "mdi:heart-outline"}"></ha-icon>
                                </button>

                                <a href="${this._getJellyfinUrl(e) || "#"}" target="_blank" rel="noopener noreferrer" class="action-btn" title="Open in Jellyfin" @click=${(s) => {
      this._haptic(), this._getJellyfinUrl(e) || (s.preventDefault(), this._openExternalUrl(e.jellyfin_url));
    }}>
                                    <ha-icon icon="mdi:open-in-new"></ha-icon>
                                </a>

                                ${this.hass?.user?.is_admin === !1 ? p : l`
                                <button class="action-btn btn-danger" @click=${() => {
      this._haptic(), this._confirmDelete = !0;
    }} title="Delete Item">
                                    <ha-icon icon="mdi:trash-can-outline"></ha-icon>
                                </button>`}
                            </div>
                        `}
                </div>
            </div>

            <div class="details-col">
                <div class="header-group">
                    <h1>${e.name}</h1>
                    <div class="header-sub">
                        ${e.series_name ? l`<span>${e.series_name}</span>` : p}
                        ${e.type === "Episode" && e.season != null && e.episode != null ? l`<span class="badge">S${String(e.season).padStart(2, "0")}E${String(e.episode).padStart(2, "0")}</span>` : p}
                        ${i ? l`<span>${i}</span>` : p}
                        <span class="badge">${e.type}</span>
                        ${e.official_rating ? l`<span class="badge">${e.official_rating}</span>` : p}
                    </div>
                </div>
                
                ${this._nextUpItem ? l`
                    <div class="next-up-card" @click=${this._playTargets.length > 0 ? this._playNextUp : void 0} style="${this._playTargets.length === 0 ? "cursor: default;" : ""}">
                        <div class="next-up-thumb-wrap">
                            <img class="next-up-thumb" src="${this._nextUpItem.poster_url || this._nextUpItem.backdrop_url || this._item.poster_url}" alt="${this._nextUpItem.name}" />
                            ${this._playTargets.length > 0 ? l`
                                <div class="next-up-play-overlay">
                                    <ha-icon icon="mdi:play"></ha-icon>
                                </div>
                            ` : p}
                        </div>
                        <div class="next-up-info">
                            <div class="next-up-header-row">
                                ${this._nextUpItem.season != null && (this._nextUpItem.episode != null || this._nextUpItem.index_number != null) ? l`
                                    <span class="next-up-ep-code">S${this._nextUpItem.season}:E${this._nextUpItem.episode ?? this._nextUpItem.index_number}</span>
                                ` : this._nextUpItem.episode != null || this._nextUpItem.index_number != null ? l`
                                    <span class="next-up-ep-code">E${this._nextUpItem.episode ?? this._nextUpItem.index_number}</span>
                                ` : p}
                                <span class="next-up-badge">NEXT UP</span>
                            </div>
                            <h3 class="next-up-title">${this._nextUpItem.name}</h3>
                            <div class="next-up-sub">
                                ${this._nextUpItem.runtime_minutes ? l`<span>${this._formatRuntime(this._nextUpItem.runtime_minutes)}</span>` : p}
                                ${this._nextUpItem.rating ? l`
                                    <span>•</span>
                                    <span class="next-up-rating"><ha-icon icon="mdi:star"></ha-icon> ${this._nextUpItem.rating.toFixed(1)}</span>
                                ` : p}
                            </div>
                        </div>
                        ${this._playTargets.length > 0 ? l`
                            <button class="next-up-cast-btn" title="${this._getNextUpPlayTitle()}" @click=${(s) => {
      s.stopPropagation(), this._playNextUp();
    }}>
                                <ha-icon icon="${this._getNextUpPlayIcon()}"></ha-icon>
                            </button>
                        ` : p}
                    </div>
                ` : p}

                <div class="stats-row">
                    ${e.rating ? l`
                        <div class="stat-item">
                            <ha-icon icon="mdi:star" style="color: #FBC02D;"></ha-icon>
                            <span>${e.rating.toFixed(1)}</span>
                        </div>
                    ` : p}
                    ${t ? l`
                        ${e.unplayed_count !== void 0 ? l`
                            <div class="stat-item">
                                <ha-icon icon="mdi:television-classic"></ha-icon>
                                <span>${e.unplayed_count} Unplayed</span>
                            </div>
                        ` : p}
                    ` : l`
                        ${e.runtime_minutes ? l`
                            <div class="stat-item">
                                <ha-icon icon="mdi:clock-outline"></ha-icon>
                                <span>${this._formatRuntime(e.runtime_minutes)}</span>
                            </div>
                        ` : p}
                    `}
                </div>

                ${e.description ? l`<div class="description">${e.description}</div>` : p}

                ${e.genres && e.genres.length > 0 ? l`
                    <div class="genres-list">
                        ${e.genres.map((s) => l`<span class="genre-tag">${s}</span>`)}
                    </div>
                ` : p}

                ${this._renderMediaDetails(t && this._nextUpItem ? this._nextUpItem : e)}
            </div>
        </div>
        `;
  }
  _renderEpisodesContent() {
    if (!this._item) return l``;
    const e = this._item.name, t = Array.from(
      new Set(
        this._episodes.map((a) => a.season).filter((a) => typeof a == "number" && !isNaN(a))
      )
    ).sort((a, s) => a - s), i = this._selectedSeason && this._selectedSeason !== "all" ? this._episodes.filter((a) => a.season === this._selectedSeason) : this._episodes;
    return l`
            <div class="episodes-container">
                <div class="episodes-header">
                    <button class="back-btn" @click=${(a) => this._toggleEpisodesView(a)} type="button" title="Back to Details">
                        <ha-icon icon="mdi:arrow-left"></ha-icon>
                    </button>
                    <h2 class="episodes-title">${e}</h2>
                </div>

                ${t.length > 1 ? l`
                    <div class="season-selector">
                        <button class="season-tab ${this._selectedSeason === "all" || !this._selectedSeason ? "active" : ""}" @click=${() => {
      this._haptic("selection"), this._selectedSeason = "all", this.requestUpdate();
    }}>All</button>
                        ${t.map((a) => l`
                            <button class="season-tab ${this._selectedSeason === a ? "active" : ""}" @click=${() => {
      this._haptic("selection"), this._selectedSeason = a, this.requestUpdate();
    }}>Season ${a}</button>
                        `)}
                    </div>
                ` : p}
                
                <div class="episodes-list">
                    ${i.length === 0 ? l`
                        <div style="text-align: center; color: rgba(255,255,255,0.6); padding: 40px 20px;">
                            No episodes found.
                        </div>
                    ` : i.map((a) => {
      const s = !!(this._nextUpItem && a.id === this._nextUpItem.id), o = a.season ? `S${a.season}:E${a.episode ?? a.index_number ?? ""}` : a.episode ?? a.index_number ? `E${a.episode ?? a.index_number}` : "", r = this._formatRuntime(a.runtime_minutes);
      return l`
                            <div class="episode-row ${s ? "next-up-highlight" : ""}"
                                @click=${(n) => {
        n.stopPropagation(), this._playTargets.length > 0 && this._handlePlayEpisode(a);
      }}
                                @touchstart=${(n) => this._handleRowTouchStart(n)}
                                @touchmove=${(n) => this._handleRowTouchMove(n)}
                                @touchend=${(n) => this._handleRowTouchEnd(n)}
                                @touchcancel=${(n) => this._handleRowTouchEnd(n)}
                                style="${this._playTargets.length === 0 ? "cursor: default;" : ""}">
                                
                                <div class="episode-thumb-wrap">
                                    <img class="episode-thumb" src="${a.poster_url || a.backdrop_url || this._item.poster_url}" alt="${a.name || ""}" />
                                    ${this._playTargets.length > 0 ? l`
                                        <div class="episode-play-overlay">
                                            <ha-icon icon="mdi:play"></ha-icon>
                                        </div>
                                    ` : p}
                                </div>
                                
                                <div class="episode-content">
                                    ${o || s ? l`
                                        <div class="episode-header-line">
                                            ${o ? l`<span class="episode-number">${o}</span>` : p}
                                            ${s ? l`<span class="next-up-badge">NEXT UP</span>` : p}
                                        </div>
                                    ` : p}

                                    <h4 class="episode-title" title="${a.name || "Episode"}">${a.name || "Episode"}</h4>
                                    
                                    ${r || a.rating ? l`
                                        <div class="episode-meta">
                                            ${r ? l`<span>${r}</span>` : p}
                                            ${r && a.rating ? l`<span class="meta-dot">•</span>` : p}
                                            ${a.rating ? l`<span class="episode-rating"><ha-icon icon="mdi:star"></ha-icon>${a.rating.toFixed(1)}</span>` : p}
                                        </div>
                                    ` : p}
                                </div>

                                <div class="episode-actions">
                                    <button class="play-episode-btn watched-btn ${a.is_played ? "active" : ""}"
                                        @click=${(n) => {
        n.stopPropagation(), this._handleMarkEpisodeWatched(a);
      }}
                                        @touchstart=${(n) => n.stopPropagation()}
                                        @touchend=${(n) => n.stopPropagation()}
                                        type="button"
                                        title="${a.is_played ? "Mark Unwatched" : "Mark Watched"}">
                                        <ha-icon icon="mdi:check"></ha-icon>
                                    </button>

                                    ${this._playTargets.length > 0 ? l`
                                        <button class="play-episode-btn"
                                            @click=${(n) => {
        n.stopPropagation(), this._handlePlayEpisode(a);
      }}
                                            @touchstart=${(n) => n.stopPropagation()}
                                            @touchend=${(n) => n.stopPropagation()}
                                            type="button"
                                            title="${this._getEpisodePlayTitle()}">
                                            <ha-icon icon="${this._getEpisodePlayIcon()}"></ha-icon>
                                        </button>
                                    ` : p}
                                </div>
                            </div>
                        `;
    })}
                </div>
            </div>
        `;
  }
  _formatRuntime(e) {
    if (!e) return "";
    const t = Math.floor(e / 60), i = e % 60;
    return t > 0 ? `${t}h ${i}m` : `${i} min`;
  }
  _renderMediaDetails(e) {
    const t = [], i = e.media_streams || [], a = i.find((o) => o.Type?.toLowerCase() === "video");
    if (a) {
      if (a.Width && a.Height) {
        let u = "";
        a.Width >= 3800 || a.Height >= 2e3 ? u = "4K UHD" : a.Height >= 1e3 || a.Width >= 1900 ? u = "1080p" : a.Height >= 700 || a.Width >= 1200 ? u = "720p" : u = `${a.Width}x${a.Height}`, t.push(l`<span class="tech-chip"><ha-icon icon="mdi:video-outline"></ha-icon>${u}</span>`);
      }
      const o = (a.VideoRangeType || "").toUpperCase(), r = (a.VideoRange || "").toUpperCase(), n = (a.ColorTransfer || "").toLowerCase(), c = a.DvProfile;
      let h = e.dynamic_range || "";
      h || (o.startsWith("DOVI") || c != null ? h = "Dolby Vision" : o === "HDR10PLUS" || o === "HDR10+" ? h = "HDR10+" : o === "HDR10" || n === "smpte2084" ? h = "HDR10" : o === "HLG" || n === "arib-std-b67" ? h = "HLG" : r === "HDR" && (h = "HDR")), h && h !== "SDR" && t.push(l`<span class="tech-chip tech-chip-hdr"><ha-icon icon="mdi:hdr"></ha-icon>${h}</span>`), a.Codec && t.push(l`<span class="tech-chip">${a.Codec.toUpperCase()}</span>`);
    }
    const s = i.find((o) => o.Type?.toLowerCase() === "audio" && !!o.IsDefault) || i.find((o) => o.Type?.toLowerCase() === "audio");
    if (s && (s.Codec && t.push(l`<span class="tech-chip"><ha-icon icon="mdi:volume-high"></ha-icon>${s.Codec.toUpperCase()}</span>`), s.Channels)) {
      let o = `${s.Channels} ch`;
      s.Channels === 6 ? o = "5.1" : s.Channels === 8 ? o = "7.1" : s.Channels === 2 && (o = "Stereo"), t.push(l`<span class="tech-chip">${o}</span>`);
    }
    return t.length === 0 ? l`` : l`
            <div class="divider"></div>
            <div class="tech-specs-row">
                ${t}
            </div>
        `;
  }
  _haptic(e = "selection") {
    const t = new CustomEvent("haptic", {
      detail: e,
      bubbles: !0,
      composed: !0
    });
    this.dispatchEvent(t), window.dispatchEvent(new CustomEvent("haptic", {
      detail: e,
      bubbles: !0,
      composed: !0
    }));
    try {
      if (typeof navigator < "u" && typeof navigator.vibrate == "function") {
        const i = e === "medium" || e === "heavy" ? 20 : e === "success" ? [15, 50, 15] : 10;
        navigator.vibrate(i);
      }
    } catch {
    }
  }
  _handleRowTouchStart(e) {
    e.touches.length > 0 && (this._rowTouchStartX = e.touches[0].clientX, this._rowTouchStartY = e.touches[0].clientY, e.currentTarget.classList.add("active-press"));
  }
  _handleRowTouchMove(e) {
    if (e.touches.length > 0) {
      const t = Math.abs(e.touches[0].clientX - this._rowTouchStartX), i = Math.abs(e.touches[0].clientY - this._rowTouchStartY);
      (t > 10 || i > 10) && e.currentTarget.classList.remove("active-press");
    }
  }
  _handleRowTouchEnd(e) {
    e.currentTarget.classList.remove("active-press");
  }
  _getTargetDisplayName(e) {
    if (e.name) return e.name;
    if (e.type === "cast") return "Cast to Chromecast";
    if (e.type === "client") {
      const t = this.hass?.locale?.language || this.hass?.language || "en";
      return d(t, "editor.action_play_client") || "Play on Jellyfin Client";
    }
    if (e.type === "browser" || e.type === "play-browser") {
      const t = this.hass?.locale?.language || this.hass?.language || "en";
      return d(t, "modal.play_in_browser") || "Play in Browser";
    }
    return Ae(this.hass, e.service);
  }
  _renderPrimaryPlayButton(e) {
    if (this._playTargets.length === 0) return p;
    if (this._playTargets.length === 1) {
      const t = this._playTargets[0], i = t.type === "browser" || t.type === "play-browser", a = t.type === "client", s = t.icon || (t.type === "cast" ? "mdi:cast" : a ? "mdi:television-play" : i ? "mdi:monitor" : "mdi:play"), o = this._getTargetDisplayName(t);
      return l`
                <button class="primary-play-btn" @click=${this._handlePlay} title="${o}">
                    <ha-icon icon="${s}"></ha-icon>
                    <span>${o}</span>
                </button>
            `;
    }
    return l`
            <button class="primary-play-btn" @click=${this._handlePlay} title="Play">
                <ha-icon icon="mdi:play"></ha-icon>
                <span>Play</span>
            </button>
        `;
  }
  _getNextUpPlayIcon() {
    if (this._playTargets.length === 1) {
      const e = this._playTargets[0].type === "browser" || this._playTargets[0].type === "play-browser", t = this._playTargets[0].type === "client";
      return this._playTargets[0].icon || (this._playTargets[0].type === "cast" ? "mdi:cast" : t ? "mdi:television-play" : e ? "mdi:monitor" : "mdi:play");
    }
    return "mdi:play";
  }
  _getNextUpPlayTitle() {
    return this._playTargets.length === 1 ? this._getTargetDisplayName(this._playTargets[0]) : "Play Next Up";
  }
  _getEpisodePlayIcon() {
    if (this._playTargets.length === 1) {
      const e = this._playTargets[0].type === "browser" || this._playTargets[0].type === "play-browser", t = this._playTargets[0].type === "client";
      return this._playTargets[0].icon || (this._playTargets[0].type === "cast" ? "mdi:cast" : t ? "mdi:television-play" : e ? "mdi:monitor" : "mdi:play");
    }
    return "mdi:play";
  }
  _getEpisodePlayTitle() {
    return this._playTargets.length === 1 ? this._getTargetDisplayName(this._playTargets[0]) : "Play Episode";
  }
  _renderTargetPickerOverlay() {
    if (!this._showTargetPicker || !this._pendingPlayItem) return p;
    const e = this._pendingPlayItem.series_name ? `${this._pendingPlayItem.series_name} - ${this._pendingPlayItem.name}` : this._pendingPlayItem.name, t = this.hass?.locale?.language || this.hass?.language || "en", i = d(t, "modal.play_on") || "Play On", a = d(t, "modal.cancel") || "Cancel";
    return l`
            <div class="target-picker-overlay" @click=${this._closeTargetPicker}>
                <div class="target-picker-card" @click=${(s) => s.stopPropagation()}>
                    <div class="target-picker-header">
                        <div class="target-picker-title-wrap">
                            <span class="target-picker-title">${i}</span>
                            <span class="target-picker-item-name">${e}</span>
                        </div>
                        <button class="target-picker-close-btn" @click=${this._closeTargetPicker} aria-label="Close" title="Close">
                            <ha-icon icon="mdi:close"></ha-icon>
                        </button>
                    </div>

                    <div class="target-picker-list">
                        ${this._playTargets.map((s) => {
      const o = s.type === "browser" || s.type === "play-browser", r = s.type === "client", n = s.icon || (s.type === "cast" ? "mdi:cast" : r ? "mdi:television-play" : o ? "mdi:monitor" : "mdi:play"), c = this._getTargetDisplayName(s), h = s.type === "cast" ? s.device || this._defaultCastDevice || "Chromecast" : r ? s.device || this._defaultClientDevice || "Jellyfin Client" : o ? "Web Browser" : s.service || "Script", u = s.show_entity_name !== !1 && s.show_entity !== !1 && this._showEntityName !== !1;
      return l`
                                <button class="target-option-btn" @click=${() => this._executePlayTarget(s, this._pendingPlayItem)}>
                                    <div class="target-icon-badge">
                                        <ha-icon icon="${n}"></ha-icon>
                                    </div>
                                    <div class="target-info">
                                        <span class="target-name">${c}</span>
                                        ${u && h ? l`<span class="target-detail">${h}</span>` : p}
                                    </div>
                                    <ha-icon icon="mdi:chevron-right" class="target-chevron"></ha-icon>
                                </button>
                            `;
    })}
                    </div>

                    <button class="target-picker-cancel-btn" @click=${this._closeTargetPicker}>
                        ${a}
                    </button>
                </div>
            </div>
        `;
  }
  _getJellyfinUrl(e) {
    const t = e || this._item;
    if (!t) return;
    let i = t.jellyfin_url;
    if (!i && t.id) {
      let s;
      if (this.hass && this.hass.states) {
        if (this._serverEntityId && this.hass.states[this._serverEntityId]) {
          const o = this.hass.states[this._serverEntityId].attributes;
          s = o?.config_external_url || o?.server_url;
        }
        if (!s) {
          for (const o in this.hass.states)
            if (o.startsWith("sensor.") || o.startsWith("media_player.")) {
              const r = this.hass.states[o].attributes;
              if (r?.config_external_url || r?.server_url) {
                s = r.config_external_url || r.server_url;
                break;
              }
            }
        }
      }
      s && s.trim() !== "" && (i = `${s.replace(/\/$/, "")}/web/index.html#!/details?id=${t.id}`);
    }
    if (!i) return;
    let a;
    if (this.hass && this.hass.states && (this._serverEntityId && this.hass.states[this._serverEntityId]?.attributes?.config_external_url && (a = this.hass.states[this._serverEntityId].attributes.config_external_url), !a)) {
      for (const s in this.hass.states)
        if (s.startsWith("sensor.") && this.hass.states[s].attributes?.config_external_url) {
          a = this.hass.states[s].attributes.config_external_url;
          break;
        }
    }
    if (a && a.trim() !== "")
      try {
        const s = new URL(i), o = new URL(a);
        s.protocol = o.protocol, s.host = o.host, s.port = o.port || "";
        const r = o.pathname === "/" ? "" : o.pathname;
        r && !s.pathname.startsWith(r) && (s.pathname = r + s.pathname);
        const n = s.toString();
        return It(n) ? n : void 0;
      } catch (s) {
        console.warn("JellyHA: Failed to parse URLs to inject external URL override", s);
      }
    return It(i) ? i : void 0;
  }
  _openExternalUrl(e) {
    const t = e || this._getJellyfinUrl();
    if (!t) return;
    try {
      const a = new URL(t);
      if (a.hostname.includes("youtube.com") || a.hostname.includes("youtu.be") || a.hostname.includes("vimeo.com")) {
        he(t, "_blank");
        return;
      }
    } catch {
    }
    const i = this._getJellyfinUrl({ ...this._item, jellyfin_url: t }) || t;
    he(i, "_blank");
  }
  /* Swipe to Close Logic */
  _getScrollParent(e) {
    if (!e) return null;
    let t = e;
    for (; t && t !== this._portalContainer && t !== document.body; ) {
      if (t.classList?.contains("jellyha-modal-surface") || t.classList?.contains("default-layout") || t.classList?.contains("episodes-list"))
        return t.scrollHeight > t.clientHeight ? t : null;
      const { overflowY: i } = window.getComputedStyle(t);
      if ((i === "auto" || i === "scroll") && t.scrollHeight > t.clientHeight)
        return t;
      t = t.parentElement;
    }
    return null;
  }
};
D.styles = re`
        /* Styles handled in _getPortalStyles */
    `;
N([
  B({ attribute: !1 })
], D.prototype, "hass", 2);
N([
  f()
], D.prototype, "_item", 2);
N([
  f()
], D.prototype, "_nextUpItem", 2);
N([
  f()
], D.prototype, "_defaultCastDevice", 2);
N([
  f()
], D.prototype, "_defaultClientDevice", 2);
N([
  f()
], D.prototype, "_serverEntityId", 2);
N([
  f()
], D.prototype, "_subtitleMode", 2);
N([
  f()
], D.prototype, "_subtitleLanguage", 2);
N([
  f()
], D.prototype, "_playTargets", 2);
N([
  f()
], D.prototype, "_showTargetPicker", 2);
N([
  f()
], D.prototype, "_pendingPlayItem", 2);
N([
  f()
], D.prototype, "_showEntityName", 2);
N([
  f()
], D.prototype, "_open", 2);
N([
  f()
], D.prototype, "_confirmDelete", 2);
N([
  f()
], D.prototype, "_viewMode", 2);
N([
  f()
], D.prototype, "_episodes", 2);
N([
  f()
], D.prototype, "_selectedSeason", 2);
N([
  f()
], D.prototype, "_touchStartY", 2);
N([
  f()
], D.prototype, "_currentTranslateY", 2);
N([
  f()
], D.prototype, "_isDragging", 2);
D = N([
  ae("jellyha-item-details-modal")
], D);
var Da = Object.defineProperty, La = Object.getOwnPropertyDescriptor, Qt = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? La(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Da(t, i, s), s;
};
function St(e, t, i) {
  const a = new CustomEvent(t, {
    bubbles: !0,
    composed: !0,
    detail: i
  });
  e.dispatchEvent(a);
}
let dt = class extends G {
  constructor() {
    super(...arguments), this._filterCastDevices = (e) => {
      const t = e?.entity_id;
      if (!t || !t.startsWith("media_player."))
        return !1;
      if (t === this._config?.default_cast_device)
        return !0;
      const i = this.hass?.entities?.[t]?.platform;
      return i ? i === "cast" : !t.startsWith("media_player.jellyha_");
    }, this._filterClientDevices = (e) => this._isConfiguredClientDevice(e);
  }
  setConfig(e) {
    this._config = e;
  }
  render() {
    if (!this.hass || !this._config)
      return l``;
    const e = this._config.click_action || "more-info", t = this._config.hold_action || "jellyfin", i = this._config.double_tap_action || "none", a = e === "cast" || t === "cast" || i === "cast", s = e === "play-client" || t === "play-client" || i === "play-client", o = this.hass.locale?.language || this.hass.language, r = Object.keys(this.hass.states || {}).filter(
      (y) => y.startsWith("sensor.") && (y.endsWith("_library") || y === "sensor.jellyha_library") && (y.includes("jellyha") || this.hass.states[y]?.attributes?.integration === "jellyha")
    );
    this._config.entity && !r.includes(this._config.entity) && r.unshift(this._config.entity);
    const c = this._config.layout === "grid" && this._config.enable_pagination === !1 && (this._config.auto_swipe_interval || 0) > 0 ? d(o, "editor.rows") : d(o, "editor.columns"), u = [d(o, `editor.media_type_${this._config.media_type || "both"}`) || this._config.media_type || "both"];
    this._config.status_filter && this._config.status_filter !== "all" && u.push(d(o, `editor.filter_${this._config.status_filter}`) || this._config.status_filter), this._config.filter_favorites && u.push(d(o, "editor.filter_favorites") || "Favorites"), this._config.filter_newly_added && u.push(d(o, "editor.filter_new_items") || "New");
    const _ = u.join(" · "), m = [
      `${this._config.items_per_page ?? 5}/page`,
      this._config.enable_pagination !== !1 ? "Pagination" : "Continuous"
    ];
    this._config.show_search && m.push("Search"), this._config.show_roulette && m.push("Roulette");
    const g = m.join(" · "), b = [
      `Tap: ${d(o, `editor.action_${e.replace("-", "_")}`) || e}`,
      `Hold: ${d(o, `editor.action_${t.replace("-", "_")}`) || t}`
    ].join(" · ");
    return l`
      <div class="card-config">
        <!-- Essentials (always visible) -->
        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
      entity: {
        domain: "sensor",
        ...r.length > 0 ? { include_entities: r } : {}
      }
    }}
            .value=${this._config.entity}
            label="${d(o, "editor.entity")}"
            @value-changed=${this._entityChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{ text: {} }}
            .value=${this._config.title || ""}
            .label=${d(o, "editor.title")}
            label="${d(o, "editor.title")}"
            @value-changed=${this._titleChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
      select: {
        mode: "box",
        options: [
          { value: "carousel", label: d(o, "editor.layout_carousel") },
          { value: "grid", label: d(o, "editor.layout_grid") },
          { value: "list", label: d(o, "editor.layout_list") },
          { value: "featured", label: d(o, "editor.layout_featured") }
        ]
      }
    }}
            .value=${this._config.layout || "carousel"}
            .label=${d(o, "editor.layout")}
            label="${d(o, "editor.layout")}"
            @value-changed=${this._layoutChanged}
          ></ha-selector>
        </div>

        <!-- Section 1: Content & Filters -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:filter-variant"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(o, "editor.section_content") || "Content & Filters"}</span>
              <span class="panel-summary">${_}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "both", label: d(o, "editor.media_type_both") },
          { value: "movies", label: d(o, "editor.media_type_movies") },
          { value: "series", label: d(o, "editor.media_type_series") },
          { value: "next_up", label: d(o, "editor.media_type_next_up") }
        ]
      }
    }}
                .value=${this._config.media_type || "both"}
                .label=${d(o, "editor.media_type")}
                label="${d(o, "editor.media_type")}"
                @value-changed=${this._mediaTypeChanged}
              ></ha-selector>
            </div>

            ${this._config.media_type === "series" || this._config.media_type === "both" || !this._config.media_type ? l`
              <div class="side-by-side">
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "series", label: d(o, "editor.tv_content_series") },
          { value: "episodes", label: d(o, "editor.tv_content_episodes") }
        ]
      }
    }}
                    .value=${this._config.tv_content || "series"}
                    .label=${d(o, "editor.tv_content")}
                    label="${d(o, "editor.tv_content")}"
                    @value-changed=${this._tvContentChanged}
                  ></ha-selector>
                </div>
                ${this._config.tv_content === "episodes" ? l`
                  <div class="checkbox-row">
                    <ha-switch
                      .checked=${this._config.use_series_image === !0}
                      @change=${this._useSeriesImageChanged}
                    ></ha-switch>
                    <span>${d(o, "editor.use_series_image")}</span>
                  </div>
                ` : p}
              </div>
            ` : ""}

            ${this._config.media_type === "next_up" ? l`
              <div class="checkbox-row" style="margin-bottom: 16px;">
                <ha-switch
                  .checked=${this._config.use_series_image === !0}
                  @change=${this._useSeriesImageChanged}
                ></ha-switch>
                <span>${d(o, "editor.use_series_image")}</span>
              </div>
            ` : ""}

            ${this._config.media_type !== "next_up" ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "date_added_desc", label: d(o, "editor.sort_date_added_desc") },
          { value: "date_added_asc", label: d(o, "editor.sort_date_added_asc") },
          { value: "title_asc", label: d(o, "editor.sort_title_asc") },
          { value: "title_desc", label: d(o, "editor.sort_title_desc") },
          { value: "year_desc", label: d(o, "editor.sort_year_desc") },
          { value: "year_asc", label: d(o, "editor.sort_year_asc") },
          { value: "last_played_desc", label: d(o, "editor.sort_last_played_desc") },
          { value: "last_played_asc", label: d(o, "editor.sort_last_played_asc") }
        ]
      }
    }}
                    .value=${this._config.sort_option || "date_added_desc"}
                    .label=${d(o, "editor.sort_order")}
                    label="${d(o, "editor.sort_order")}"
                    @value-changed=${this._sortOptionChanged}
                  ></ha-selector>
                </div>
              ` : ""}

            <div class="side-by-side">
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "all", label: d(o, "editor.filter_all") },
          { value: "unwatched", label: d(o, "editor.filter_unwatched") },
          { value: "watched", label: d(o, "editor.filter_watched") }
        ]
      }
    }}
                  .value=${this._config.status_filter || "all"}
                  .label=${d(o, "editor.filter_watch_status")}
                  label="${d(o, "editor.filter_watch_status")}"
                  @value-changed=${this._statusFilterChanged}
                ></ha-selector>
              </div>

              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      number: {
        min: 0,
        max: 30,
        mode: "box",
        unit_of_measurement: "days"
      }
    }}
                  .value=${this._config.new_badge_days !== void 0 && this._config.new_badge_days !== null ? this._config.new_badge_days : 3}
                  .label=${d(o, "editor.new_badge_days")}
                  label="${d(o, "editor.new_badge_days")}"
                  @value-changed=${this._newBadgeDaysChanged}
                ></ha-selector>
              </div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.filter_favorites === !0}
                  @change=${this._filterFavoritesChanged}
                ></ha-switch>
                <span>${d(o, "editor.filter_favorites")}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.filter_newly_added === !0}
                  @change=${this._filterNewlyAddedChanged}
                ></ha-switch>
                <span>${d(o, "editor.filter_new_items")}</span>
              </div>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 2: Appearance & Display -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:palette"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(o, "editor.section_appearance") || "Appearance & Display"}</span>
              <span class="panel-summary">${g}</span>
            </div>
          </div>
          <div class="panel-content">
            ${!this._config.layout || this._config.layout === "carousel" ? l`
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "center", label: d(o, "editor.alignment_center") || "Center" },
          { value: "left", label: d(o, "editor.alignment_left") || "Left" }
        ]
      }
    }}
                  .value=${this._config.horizontal_alignment || "center"}
                  .label=${d(o, "editor.horizontal_alignment") || "Carousel Alignment"}
                  label="${d(o, "editor.horizontal_alignment") || "Carousel Alignment"}"
                  @value-changed=${this._horizontalAlignmentChanged}
                ></ha-selector>
              </div>
            ` : ""}

            ${this._config.layout === "grid" || this._config.layout === "list" || this._config.layout === "featured" ? l`
                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
      number: {
        min: 1,
        max: this._config.layout === "featured" ? 4 : this._config.layout === "list" ? 8 : 12,
        mode: "slider"
      }
    }}
                      .value=${this._config.columns || 1}
                      .label=${this._config.layout === "featured" ? `${d(o, "editor.columns")}: ${this._config.columns || 1}` : `${c}: ${(this._config.columns || 1) === 1 ? d(o, "editor.auto") : this._config.columns}`}
                      label="${this._config.layout === "featured" ? `${d(o, "editor.columns")}: ${this._config.columns || 1}` : `${c}: ${(this._config.columns || 1) === 1 ? d(o, "editor.auto") : this._config.columns}`}"
                      @value-changed=${this._columnsChanged}
                    ></ha-selector>
                  </div>
                  ${this._config.layout === "featured" ? l`
                    <div class="helper-text" style="margin-top: -8px; margin-bottom: 12px;">
                      ${d(o, "editor.featured_columns_helper")}
                    </div>
                    <div class="form-row">
                      <ha-selector
                        .hass=${this.hass}
                        .selector=${{
      number: {
        min: 2,
        max: 3,
        mode: "slider"
      }
    }}
                        .value=${this._config.rows || 3}
                        .label=${`${d(o, "editor.featured_rows") || "Rows"}: ${this._config.rows || 3}`}
                        label="${`${d(o, "editor.featured_rows") || "Rows"}: ${this._config.rows || 3}`}"
                        @value-changed=${this._rowsChanged}
                      ></ha-selector>
                    </div>
                    <div class="helper-text" style="margin-top: -8px; margin-bottom: 12px;">
                      ${d(o, "editor.featured_rows_helper")}
                    </div>
                  ` : ""}
                ` : ""}

            ${this._config.layout === "featured" ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      number: {
        min: 0,
        max: 20,
        mode: "box"
      }
    }}
                    .value=${this._config.max_pages !== void 0 && this._config.max_pages !== null ? this._config.max_pages : 5}
                    .label=${d(o, "editor.max_pages")}
                    label="${d(o, "editor.max_pages")}"
                    @value-changed=${this._maxPagesChanged}
                  ></ha-selector>
                </div>
              ` : l`
                <div class="side-by-side">
                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
      number: {
        min: 1,
        max: 50,
        mode: "box"
      }
    }}
                      .value=${this._config.items_per_page !== void 0 && this._config.items_per_page !== null ? this._config.items_per_page : 5}
                      .label=${d(o, "editor.items_per_page")}
                      label="${d(o, "editor.items_per_page")}"
                      @value-changed=${this._itemsPerPageChanged}
                    ></ha-selector>
                  </div>

                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
      number: {
        min: 0,
        max: 20,
        mode: "box"
      }
    }}
                      .value=${this._config.max_pages !== void 0 && this._config.max_pages !== null ? this._config.max_pages : 5}
                      .label=${d(o, "editor.max_pages")}
                      label="${d(o, "editor.max_pages")}"
                      @value-changed=${this._maxPagesChanged}
                    ></ha-selector>
                  </div>
                </div>
              `}

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      number: {
        min: 0,
        max: 60,
        mode: "box",
        unit_of_measurement: "s"
      }
    }}
                .value=${this._config.auto_swipe_interval !== void 0 && this._config.auto_swipe_interval !== null ? this._config.auto_swipe_interval : 0}
                .label=${d(o, "editor.auto_swipe")}
                label="${d(o, "editor.auto_swipe")}"
                @value-changed=${this._autoSwipeIntervalChanged}
              ></ha-selector>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.enable_pagination !== !1}
                  @change=${this._enablePaginationChanged}
                ></ha-switch>
                <span>${d(o, "editor.enable_pagination")}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_pagination_dots !== !1}
                  @change=${this._showPaginationDotsChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_pagination_dots")}</span>
              </div>
            </div>

            <div class="section-divider"></div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_title !== !1}
                  @change=${this._showTitleChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_title")}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_media_type_badge !== !1}
                  @change=${this._showMediaTypeBadgeChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_media_type_badge")}</span>
              </div>
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      select: {
        multiple: !0,
        reorder: !0,
        mode: "dropdown",
        options: [
          { value: "year", label: d(o, "editor.show_year") || "Release Year" },
          ...this._isRuntimeOptionVisible() ? [{ value: "runtime", label: d(o, "editor.show_runtime") || "Runtime" }] : [],
          { value: "date_added", label: d(o, "editor.show_date_added") || "Date Added" },
          { value: "rating", label: d(o, "editor.show_rating") || "Rating (★)" },
          { value: "genres", label: d(o, "editor.show_genres") || "Genres" }
        ]
      }
    }}
                .value=${st(this._config).filter(
      (y) => y !== "runtime" || this._isRuntimeOptionVisible()
    )}
                .label=${"Metadata Items (Ordered — drag or select in order)"}
                label="Metadata Items (Ordered — drag or select in order)"
                @value-changed=${this._metadataItemsChanged}
              ></ha-selector>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_description_on_hover !== !1}
                  @change=${this._showDescriptionOnHoverChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_description")}</span>
              </div>
              <div></div>
            </div>

            <div class="side-by-side">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_watched_status !== !1}
                  @change=${this._showWatchedStatusChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_watched_status")}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_search === !0}
                  @change=${this._showSearchChanged}
                ></ha-switch>
                <span>${d(o, "editor.show_search")}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_roulette === !0}
                @change=${this._showRouletteChanged}
              ></ha-switch>
              <span>${d(o, "editor.show_roulette") || "Show Movie Roulette Button"}</span>
            </div>

            ${this._config.show_roulette === !0 ? l`
                  <div class="form-row" style="margin-left: 16px; margin-top: 4px; margin-bottom: 12px;">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{
      select: {
        mode: "box",
        options: [
          { value: "button", label: d(o, "editor.roulette_style_button") || "Smart Inline Button" },
          { value: "tile", label: d(o, "editor.roulette_style_tile") || "Roulette Poster Tile" }
        ]
      }
    }}
                      .value=${this._config.roulette_style || "button"}
                      .label=${d(o, "editor.roulette_style") || "Roulette Placement"}
                      label="${d(o, "editor.roulette_style") || "Roulette Placement"}"
                      @value-changed=${this._rouletteStyleChanged}
                    ></ha-selector>
                  </div>
                ` : ""}

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_spotlight !== !1}
                @change=${this._showSpotlightChanged}
              ></ha-switch>
              <span>${d(o, "editor.show_spotlight") || "Show Spotlight Effect"}</span>
            </div>

            ${this._config.layout === "list" || this._config.layout === "featured" ? l`
                <div class="checkbox-row" style="margin-bottom: 4px;">
                  <ha-switch
                    .checked=${this._config.show_card_backdrop !== void 0 ? this._config.show_card_backdrop !== !1 : this._config.layout === "featured" ? this._config.featured_queue_backdrop !== !1 : !0}
                    @change=${this._showCardBackdropChanged}
                  ></ha-switch>
                  <span>${d(o, "editor.show_card_backdrop")}</span>
                </div>
                <div class="helper-text" style="margin-bottom: 12px;">
                  ${d(o, "editor.show_card_backdrop_helper")}
                </div>
              ` : ""}
          </div>
        </ha-expansion-panel>

        <!-- Section 3: Interactions & Playback -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:gesture-tap"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(o, "editor.section_interactions") || "Interactions & Playback"}</span>
              <span class="panel-summary">${b}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="side-by-side">
              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "jellyfin", label: d(o, "editor.action_jellyfin") },
          { value: "play-browser", label: d(o, "editor.action_play_browser") },
          { value: "play-client", label: d(o, "editor.action_play_client") },
          { value: "cast", label: d(o, "editor.action_cast") },
          { value: "more-info", label: d(o, "editor.action_more_info") },
          { value: "trailer", label: d(o, "editor.action_trailer") },
          { value: "call-service", label: d(o, "editor.action_call_service") },
          { value: "none", label: d(o, "editor.action_none") }
        ]
      }
    }}
                  .value=${e}
                  .label=${d(o, "editor.click_action")}
                  label="${d(o, "editor.click_action")}"
                  @value-changed=${this._clickActionChanged}
                ></ha-selector>
              </div>

              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "jellyfin", label: d(o, "editor.action_jellyfin") },
          { value: "play-browser", label: d(o, "editor.action_play_browser") },
          { value: "play-client", label: d(o, "editor.action_play_client") },
          { value: "cast", label: d(o, "editor.action_cast") },
          { value: "more-info", label: d(o, "editor.action_more_info") },
          { value: "trailer", label: d(o, "editor.action_trailer") },
          { value: "call-service", label: d(o, "editor.action_call_service") },
          { value: "none", label: d(o, "editor.action_none") }
        ]
      }
    }}
                  .value=${t}
                  .label=${d(o, "editor.hold_action")}
                  label="${d(o, "editor.hold_action")}"
                  @value-changed=${this._holdActionChanged}
                ></ha-selector>
              </div>
            </div>

            <div class="side-by-side">
              <div class="form-row ${a ? "double-tap-aligned" : ""}">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "jellyfin", label: d(o, "editor.action_jellyfin") },
          { value: "play-browser", label: d(o, "editor.action_play_browser") },
          { value: "play-client", label: d(o, "editor.action_play_client") },
          { value: "cast", label: d(o, "editor.action_cast") },
          { value: "more-info", label: d(o, "editor.action_more_info") },
          { value: "trailer", label: d(o, "editor.action_trailer") },
          { value: "call-service", label: d(o, "editor.action_call_service") },
          { value: "none", label: d(o, "editor.action_none") }
        ]
      }
    }}
                  .value=${i}
                  .label=${d(o, "editor.double_tap_action")}
                  label="${d(o, "editor.double_tap_action")}"
                  @value-changed=${this._doubleTapActionChanged}
                ></ha-selector>
              </div>

              ${a ? l`
                    <div class="form-row">
                      <ha-entity-picker
                        .hass=${this.hass}
                        .value=${this._config.default_cast_device}
                        .includeDomains=${["media_player"]}
                        .entityFilter=${this._filterCastDevices}
                        .label=${d(o, "editor.default_cast_device") || "Default Cast Device"}
                        label="${d(o, "editor.default_cast_device") || "Default Cast Device"}"
                        @value-changed=${this._defaultCastDeviceChanged}
                      ></ha-entity-picker>
                    </div>

                    <div class="form-row">
                      <ha-selector
                        .hass=${this.hass}
                        .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "auto", label: d(o, "editor.subtitles_auto") || "Auto (Jellyfin User Profile)" },
          { value: "none", label: d(o, "editor.subtitles_none") || "None (Disabled)" },
          { value: "forced_only", label: d(o, "editor.subtitles_forced_only") || "Forced Only" },
          { value: "custom", label: d(o, "editor.subtitles_custom") || "Custom Language List" }
        ]
      }
    }}
                        .value=${this._config.subtitle_mode || "auto"}
                        .label=${d(o, "editor.subtitles") || "Cast Subtitles"}
                        label="${d(o, "editor.subtitles") || "Cast Subtitles"}"
                        @value-changed=${this._subtitleModeChanged}
                      ></ha-selector>
                    </div>

                    ${this._config.subtitle_mode === "custom" ? l`
                        <div class="form-row">
                          <ha-selector
                            .hass=${this.hass}
                            .selector=${{ text: {} }}
                            .value=${this._config.subtitle_language || ""}
                            .label=${d(o, "editor.subtitle_languages") || "Cast Subtitle Priority (e.g. sl, en)"}
                            label="${d(o, "editor.subtitle_languages") || "Cast Subtitle Priority (e.g. sl, en)"}"
                            @value-changed=${this._subtitleLanguageChanged}
                          ></ha-selector>
                        </div>
                      ` : ""}
                  ` : l`<div></div>`}
            </div>

            ${s ? l`
                <div class="form-row">
                  <ha-entity-picker
                    .hass=${this.hass}
                    .value=${this._config.default_client_device}
                    .includeDomains=${["media_player"]}
                    .entityFilter=${this._filterClientDevices}
                    .label=${d(o, "editor.default_client_device") || "Default Jellyfin Client"}
                    label="${d(o, "editor.default_client_device") || "Default Jellyfin Client"}"
                    @value-changed=${this._defaultClientDeviceChanged}
                  ></ha-entity-picker>
                  ${this._hasConfiguredClientDevices() ? "" : l`
                        <div class="warning-banner">
                          <ha-icon icon="mdi:alert-circle-outline"></ha-icon>
                          <span>${d(o, "editor.no_client_devices_warning") || "No Jellyfin client devices configured in the JellyHA integration. Please configure devices in Settings → Devices & services → JellyHA → Configure."}</span>
                        </div>
                      `}
                </div>
              ` : ""}

            ${e === "call-service" ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      entity: {
        domain: "script"
      }
    }}
                    .value=${this._config.click_service || this._config.service || ""}
                    .label=${`${d(o, "editor.click_action")}: ${d(o, "editor.service_to_call")}`}
                    label="${d(o, "editor.click_action")}: ${d(o, "editor.service_to_call")}"
                    @value-changed=${this._clickServiceChanged}
                  ></ha-selector>
                </div>
              ` : ""}

            ${t === "call-service" ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      entity: {
        domain: "script"
      }
    }}
                    .value=${this._config.hold_service || this._config.service || ""}
                    .label=${`${d(o, "editor.hold_action")}: ${d(o, "editor.service_to_call")}`}
                    label="${d(o, "editor.hold_action")}: ${d(o, "editor.service_to_call")}"
                    @value-changed=${this._holdServiceChanged}
                  ></ha-selector>
                </div>
              ` : ""}

            ${i === "call-service" ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      entity: {
        domain: "script"
      }
    }}
                    .value=${this._config.double_tap_service || this._config.service || ""}
                    .label=${`${d(o, "editor.double_tap_action")}: ${d(o, "editor.service_to_call")}`}
                    label="${d(o, "editor.double_tap_action")}: ${d(o, "editor.service_to_call")}"
                    @value-changed=${this._doubleTapServiceChanged}
                  ></ha-selector>
                </div>
              ` : ""}

            <div class="section-divider"></div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.enable_browser_player !== !1}
                @change=${this._enableBrowserPlayerChanged}
              ></ha-switch>
              <span>${d(o, "editor.enable_browser_player")}</span>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_now_playing !== !1}
                @change=${this._showNowPlayingChanged}
              ></ha-switch>
              <span>${d(o, "editor.show_now_playing_overlay")}</span>
            </div>

            <div class="checkbox-row" style="margin-top: 12px; margin-bottom: 4px;">
              <ha-switch
                .checked=${this._config.enable_custom_play_actions === !0}
                @change=${this._enableCustomPlayActionsChanged}
              ></ha-switch>
              <span>${d(o, "editor.enable_custom_play_actions") || "Custom Play Actions"}</span>
            </div>
            <div class="helper-text">
              ${d(o, "editor.custom_play_actions_helper") || "When enabled, play targets in the More Info dialog are controlled by modal_play_actions in YAML. You can add multiple scripts, cast devices, or custom labels. When disabled, standard card settings are used."}
              <a
                href="https://github.com/zupancicmarko/JellyHA/blob/main/docs/cards.md#custom-play-actions-modal_play_actions"
                target="_blank"
                rel="noopener noreferrer"
              >${d(o, "editor.view_yaml_examples") || "View YAML examples ↗"}</a>
            </div>
            ${this._config.enable_custom_play_actions && (!this._config.modal_play_actions || this._config.modal_play_actions.length === 0) ? l`
                <div class="warning-banner">
                  <ha-icon icon="mdi:alert-outline"></ha-icon>
                  <span>${d(o, "editor.custom_play_actions_none_configured") || "None of the actions have been selected yet. Configure a Cast device or Script above, or define custom play targets in YAML under modal_play_actions."}</span>
                </div>
              ` : ""}
          </div>
        </ha-expansion-panel>
      </div>
    `;
  }
  _entityChanged(e) {
    this._updateConfig("entity", e.detail.value);
  }
  _showRouletteChanged(e) {
    this._updateConfig("show_roulette", e.target.checked);
  }
  _rouletteStyleChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("roulette_style", t);
  }
  _titleChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("title", t);
  }
  _layoutChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("layout", t);
  }
  _columnsChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("columns", Number(t));
  }
  _rowsChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("rows", Number(t));
  }
  _mediaTypeChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("media_type", t);
  }
  _tvContentChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("tv_content", t);
  }
  _itemsPerPageChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== "" && t !== null && t !== void 0 ? this._updateConfig("items_per_page", Number(t)) : this._updateConfig("items_per_page", null);
  }
  _maxPagesChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t === "" || t === null || t === void 0 ? this._updateConfig("max_pages", null) : this._updateConfig("max_pages", Number(t));
  }
  _autoSwipeIntervalChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("auto_swipe_interval", Number(t || 0));
  }
  _newBadgeDaysChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t === "" || t === null || t === void 0 ? this._updateConfig("new_badge_days", null) : this._updateConfig("new_badge_days", Number(t));
  }
  _clickActionChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("click_action", t);
  }
  _holdActionChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("hold_action", t);
  }
  _doubleTapActionChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("double_tap_action", t);
  }
  _clickServiceChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("click_service", t);
  }
  _holdServiceChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("hold_service", t);
  }
  _doubleTapServiceChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("double_tap_service", t);
  }
  _isConfiguredClientDevice(e) {
    const t = e?.entity_id;
    if (!t || !t.startsWith("media_player."))
      return !1;
    const i = this.hass?.states?.[t] || e;
    if (!i || i.state === "unavailable" || i.state === "unknown" || this.hass?.states && !this.hass.states[t])
      return !1;
    const a = this.hass?.entities?.[t];
    if (a?.disabled_by)
      return !1;
    const s = String(i?.attributes?.friendly_name || "");
    if (t.includes("library_browser") || t.includes("media_browser") || s.toLowerCase().includes("library browser"))
      return !1;
    const o = a?.unique_id || "";
    return o.includes("_media_browser") || o === "JellyHA_media_browser" || o.includes("_media_player_") && !o.includes("_device_player_") || !(a?.platform === "jellyha" || t.startsWith("media_player.jellyha_") || i?.attributes?.device_id !== void 0) ? !1 : !!(i?.attributes?.device_id || o.includes("_device_player_") || s.startsWith("Device ") || t.includes("_device_"));
  }
  _hasConfiguredClientDevices() {
    return this.hass?.states ? Object.keys(this.hass.states).some(
      (e) => this._isConfiguredClientDevice(this.hass.states[e])
    ) : !1;
  }
  _defaultClientDeviceChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("default_client_device", t);
  }
  _defaultCastDeviceChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    this._updateConfig("default_cast_device", t);
  }
  _subtitleModeChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("subtitle_mode", t);
  }
  _subtitleLanguageChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("subtitle_language", t);
  }
  _showNowPlayingChanged(e) {
    const t = e.target;
    this._updateConfig("show_now_playing", t.checked);
  }
  _enableBrowserPlayerChanged(e) {
    const i = e.target.checked, a = { ...this._config, enable_browser_player: i };
    if (a.enable_custom_play_actions && a.modal_play_actions)
      if (i) {
        if (!a.modal_play_actions.some((o) => o.type === "browser" || o.type === "play-browser")) {
          const o = a.modal_play_actions.findIndex((n) => n.type === "cast"), r = o !== -1 ? o + 1 : 0;
          a.modal_play_actions = [
            ...a.modal_play_actions.slice(0, r),
            {
              type: "browser",
              name: "Play in Browser",
              icon: "mdi:monitor"
            },
            ...a.modal_play_actions.slice(r)
          ];
        }
      } else
        a.modal_play_actions = a.modal_play_actions.filter(
          (s) => s.type !== "browser" && s.type !== "play-browser"
        );
    this._config = a, St(this, "config-changed", { config: a });
  }
  _metadataItemsChanged(e) {
    const t = Array.isArray(e.detail.value) ? e.detail.value : [], i = {
      ...this._config,
      metadata_items: t,
      show_year: t.includes("year"),
      show_runtime: t.includes("runtime"),
      show_date_added: t.includes("date_added"),
      show_ratings: t.includes("rating"),
      show_genres: t.includes("genres")
    };
    this._config = i, St(this, "config-changed", { config: i });
  }
  _showTitleChanged(e) {
    const t = e.target;
    this._updateConfig("show_title", t.checked);
  }
  _showYearChanged(e) {
    const t = e.target;
    this._updateConfig("show_year", t.checked);
  }
  _showRatingsChanged(e) {
    const t = e.target;
    this._updateConfig("show_ratings", t.checked);
  }
  _isRuntimeOptionVisible() {
    const e = this._config?.media_type, t = this._config?.tv_content || "series";
    return !(e === "series" && t === "series");
  }
  _showRuntimeChanged(e) {
    const t = e.target;
    this._updateConfig("show_runtime", t.checked);
  }
  _showMediaTypeBadgeChanged(e) {
    const t = e.target;
    this._updateConfig("show_media_type_badge", t.checked);
  }
  _showWatchedStatusChanged(e) {
    const t = e.target;
    this._updateConfig("show_watched_status", t.checked);
  }
  _showGenresChanged(e) {
    const t = e.target;
    this._updateConfig("show_genres", t.checked);
  }
  _showDateAddedChanged(e) {
    const t = e.target;
    this._updateConfig("show_date_added", t.checked);
  }
  _showDescriptionOnHoverChanged(e) {
    const t = e.target;
    this._updateConfig("show_description_on_hover", t.checked);
  }
  _showSpotlightChanged(e) {
    const t = e.target;
    this._updateConfig("show_spotlight", t.checked);
  }
  _showCardBackdropChanged(e) {
    const t = e.target;
    this._updateConfig("show_card_backdrop", t.checked), this._updateConfig("featured_queue_backdrop", t.checked);
  }
  _horizontalAlignmentChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("horizontal_alignment", t);
  }
  _enablePaginationChanged(e) {
    const t = e.target;
    this._updateConfig("enable_pagination", t.checked);
  }
  _showPaginationDotsChanged(e) {
    const t = e.target;
    this._updateConfig("show_pagination_dots", t.checked);
  }
  _filterFavoritesChanged(e) {
    const t = e.target;
    this._updateConfig("filter_favorites", t.checked);
  }
  _statusFilterChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("status_filter", t);
  }
  _filterNewlyAddedChanged(e) {
    const t = e.target;
    this._updateConfig("filter_newly_added", t.checked);
  }
  _showSearchChanged(e) {
    const t = e.target;
    this._updateConfig("show_search", t.checked);
  }
  _sortOptionChanged(e) {
    const t = e.detail?.value !== void 0 ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("sort_option", t);
  }
  _useSeriesImageChanged(e) {
    const t = e.target;
    this._updateConfig("use_series_image", t.checked);
  }
  _enableCustomPlayActionsChanged(e) {
    const i = e.target.checked;
    if (!this._config) return;
    const a = { ...this._config, enable_custom_play_actions: i };
    if (i) {
      if (!a.modal_play_actions || a.modal_play_actions.length === 0) {
        const s = [];
        this._config.default_cast_device && s.push({
          type: "cast",
          name: "Cast to Chromecast",
          device: this._config.default_cast_device,
          icon: "mdi:cast"
        }), this._config.default_client_device && s.push({
          type: "client",
          name: "Play on Jellyfin Client",
          device: this._config.default_client_device,
          icon: "mdi:television-play"
        }), this._config.enable_browser_player !== !1 && s.push({
          type: "browser",
          name: "Play in Browser",
          icon: "mdi:monitor"
        });
        const o = this._config.modal_service || (this._config.click_action === "call-service" ? this._config.click_service || this._config.service : void 0) || (this._config.hold_action === "call-service" ? this._config.hold_service : void 0) || (this._config.double_tap_action === "call-service" ? this._config.double_tap_service : void 0) || this._config.click_service || this._config.service;
        o && s.push({
          type: "script",
          name: Ae(this.hass, o),
          service: o,
          icon: "mdi:play"
        }), s.length > 0 && (a.modal_play_actions = s);
      } else if (this._config.enable_browser_player !== !1 && !a.modal_play_actions.some((o) => o.type === "browser" || o.type === "play-browser")) {
        const o = a.modal_play_actions.findIndex((n) => n.type === "cast"), r = o !== -1 ? o + 1 : 0;
        a.modal_play_actions = [
          ...a.modal_play_actions.slice(0, r),
          {
            type: "browser",
            name: "Play in Browser",
            icon: "mdi:monitor"
          },
          ...a.modal_play_actions.slice(r)
        ];
      }
    }
    this._config = a, St(this, "config-changed", { config: a });
  }
  _updateConfig(e, t) {
    if (!this._config)
      return;
    const i = { ...this._config, [e]: t };
    this._config = i, St(this, "config-changed", { config: i });
  }
};
dt.styles = re`
    .form-row {
      margin-bottom: 16px;
    }
    .form-row ha-textfield,
    .form-row ha-select,
    .form-row ha-entity-picker,
    .form-row ha-selector {
      width: 100%;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .side-by-side {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-bottom: 16px;
    }
    .side-by-side > .form-row {
      margin-bottom: 0;
    }
    .side-by-side > .checkbox-row {
      margin-bottom: 0;
      align-self: center;
    }
    .side-by-side > .form-row.double-tap-aligned {
      margin-top: 24px;
      align-self: end;
    }
    .helper-text {
      font-size: 0.8rem;
      color: var(--secondary-text-color, #888);
      margin-top: 4px;
      margin-left: 32px;
      line-height: 1.3;
    }
    .helper-text a {
      color: var(--primary-color, #03a9f4);
      text-decoration: none;
      font-weight: 500;
    }
    .helper-text a:hover {
      text-decoration: underline;
    }
    .warning-banner {
      margin-top: 8px;
      padding: 8px 12px;
      background: rgba(255, 152, 0, 0.12);
      border: 1px solid rgba(255, 152, 0, 0.35);
      border-radius: 8px;
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 0.85rem;
      color: var(--primary-text-color, #fff);
    }
    .warning-banner ha-icon {
      --mdc-icon-size: 20px;
      color: #ff9800;
      flex-shrink: 0;
    }
    ha-expansion-panel {
      margin-bottom: 12px;
      --expansion-panel-summary-padding: 0 16px;
      --expansion-panel-content-padding: 0;
      border-radius: var(--ha-card-border-radius, 12px);
    }
    .panel-header {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 12px 0;
      min-width: 0;
    }
    .panel-header ha-icon {
      color: var(--secondary-text-color, #888);
      flex-shrink: 0;
    }
    .panel-header-text {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }
    .panel-title {
      font-weight: 500;
      font-size: 0.95rem;
      color: var(--primary-text-color);
      line-height: 1.25;
    }
    .panel-summary {
      font-size: 0.78rem;
      color: var(--secondary-text-color, #888);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }
    .panel-content {
      padding: 12px 16px 16px;
    }
    .section-divider {
      height: 1px;
      background: var(--divider-color, rgba(127, 127, 127, 0.2));
      margin: 14px 0;
    }
  `;
Qt([
  B({ attribute: !1 })
], dt.prototype, "hass", 2);
Qt([
  f()
], dt.prototype, "_config", 2);
dt = Qt([
  ae("jellyha-library-editor")
], dt);
var Ra = Object.defineProperty, Oa = Object.getOwnPropertyDescriptor, se = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Oa(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Ra(t, i, s), s;
};
let ee = class extends G {
  constructor() {
    super(...arguments), this.layout = "grid", this.isNextUpHighlight = !1, this._pressStartTime = 0, this._isHoldActive = !1, this._itemTouchStartX = 0, this._itemTouchStartY = 0, this._rewindActive = !1, this._longPressProgress = 0, this._stopPulse = !1, this._playingAccentColor = null, this._isHovered = !1, this._playingColorUrl = null, this._longPressRaf = null, this._longPressConsumed = !1;
  }
  firstUpdated(e) {
    if (super.firstUpdated(e), typeof ResizeObserver < "u") {
      this._metaResizeObserver = new ResizeObserver(() => {
        this._checkMetaWrap();
      });
      const t = this.shadowRoot?.querySelector(".list-meta-row");
      t && this._metaResizeObserver.observe(t);
    }
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._metaResizeObserver?.disconnect(), this._longPressRaf && (cancelAnimationFrame(this._longPressRaf), this._longPressRaf = null), this._clearHoldTimer(), this._clickTimer && (clearTimeout(this._clickTimer), this._clickTimer = void 0);
  }
  updated(e) {
    super.updated(e), this._checkMetaWrap();
    const t = this.shadowRoot?.querySelector(".list-meta-row");
    t && this._metaResizeObserver && this._metaResizeObserver.observe(t);
  }
  _checkMetaWrap() {
    const e = this.shadowRoot?.querySelector(".list-meta-row"), t = this.shadowRoot?.querySelector(".media-item.list-item");
    if (e && t) {
      const i = e.offsetHeight > 22;
      t.classList.toggle("meta-wrapped", i);
    }
  }
  _getPosterThumbUrl(e) {
    const t = this.config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url;
    return t ? F(t, 80) : "";
  }
  _ensurePosterAccentColor(e) {
    const t = this._getPosterThumbUrl(e);
    if (!t || t === this._playingColorUrl) return;
    this._playingColorUrl = t, this._playingAccentColor = null;
    const i = this.shadowRoot?.querySelector("img.poster"), a = Mi(i, t);
    if (a) {
      this._playingAccentColor = a;
      return;
    }
    const s = Gt(t, (o) => {
      this._playingColorUrl === t && (this._playingAccentColor = o);
    });
    s && (this._playingAccentColor = s);
  }
  _getPlayingAccentStyle(e, t) {
    return !t && !this._isHovered ? "" : (this._ensurePosterAccentColor(e), this._playingAccentColor ? `--jf-primary: ${this._playingAccentColor};` : "");
  }
  render() {
    return !this.item || !this.config || !this.hass ? l`` : this.layout === "list" || this.layout === "featured-queue" ? this._renderListItem() : this.layout === "featured-hero" ? this._renderFeaturedHero() : this._renderMediaItem();
  }
  _renderListItem() {
    const e = this.item, t = Tt(e, this.config.new_badge_days || 0), i = this._getRating(e), a = this.config.show_media_type_badge !== !1, s = this._isItemPlaying(e), o = st(this.config), n = o.includes("rating") && i ? i.toFixed(1) : "", c = e.year ?? (e.date_added ? new Date(e.date_added).getFullYear() : void 0), h = o.includes("year") && c ? String(c) : "", u = this._isRuntimeVisible() && e.runtime_minutes ? xe(e.runtime_minutes) : "", m = o.includes("date_added") && e.date_added ? Lt(e.date_added, this.hass?.locale?.language || this.hass?.language) : "", g = e.series_name && e.season != null && e.episode != null && !isNaN(Number(e.season)) && !isNaN(Number(e.episode)) ? `S${String(Number(e.season)).padStart(2, "0")}E${String(Number(e.episode)).padStart(2, "0")}` : e.type === "Movie" ? "MOVIE" : "SERIES", b = e.series_name ? "series" : e.type === "Movie" ? "movie" : "series", y = this.config.show_subtitle !== !1, v = e.type === "Episode" || !!(e.series_name && e.name !== e.series_name), w = y && v && e.series_name && e.name !== e.series_name ? e.series_name : "", x = o.includes("genres") && e.genres && e.genres.length > 0 ? e.genres.slice(0, 3) : [], k = [], P = [];
    for (const S of o)
      S === "year" && h ? k.push(l`<span class="idle-meta-text meta-text meta-year list-year">${h}</span>`) : S === "runtime" && u ? k.push(l`<span class="idle-meta-text meta-text meta-runtime list-runtime">${u}</span>`) : S === "date_added" && m ? k.push(l`<span class="idle-meta-text meta-text meta-date-added list-date-added">${m}</span>`) : S === "rating" && n ? P.push(l`<span class="idle-rating-pill rating-pill list-rating"><ha-icon icon="mdi:star"></ha-icon><span>${n}</span></span>`) : S === "genres" && x.length > 0 && x.forEach((L) => P.push(l`<span class="genre-pill idle-genre-pill list-genre-pill" title="${L}"><span>${L}</span></span>`));
    x.length > 0;
    const $ = this.config.show_card_backdrop !== void 0 ? !!this.config.show_card_backdrop : this.config.featured_queue_backdrop !== !1, T = $ ? F(
      e.backdrop_url || (this.config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url),
      600
    ) : "", C = this.config.show_watched_status !== !1, O = C && e.is_played, X = C && e.type === "Series" && (e.unplayed_count || 0) > 0, J = (a || (t || O || X)) && !s, M = this.layout === "featured-queue" && (this.isCramped !== void 0 ? this.isCramped : !!this.classList?.contains("cramped") || (this.config.columns || 1) >= 3);
    return l`
      <div
        class="media-item list-item ${this.layout === "featured-queue" ? "featured-queue-item" : ""} ${$ ? "has-backdrop" : ""} ${s ? "playing" : ""} ${this.config.show_title === !1 ? "no-title" : ""} ${w ? "has-subtitle" : ""} ${M ? "cramped" : ""}"
        style="${this._getPlayingAccentStyle(e, s)}"
        tabindex="0"
        role="button"
        aria-label="${e.name}"
        @mouseenter="${this._handleMouseEnter}"
        @mousedown="${this._handleMouseDown}"
        @mouseup="${this._handleMouseUp}"
        @mouseleave="${this._handleMouseLeave}"
        @focusin="${this._handleMouseEnter}"
        @focusout="${this._handleFocusOut}"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @touchcancel="${this._handleTouchEnd}"
        @keydown="${this._handleKeydown}"
        @contextmenu="${this._handleContextMenu}"
      >
        ${$ ? l`
          <div class="grid-card-backdrop-container">
            <img
              class="grid-card-backdrop"
              src="${T}"
              alt=""
              loading="lazy"
              decoding="async"
              @load="${this._handleImageLoad}"
              @error="${this._handleImageError}"
            />
            <div class="list-card-backdrop-scrim"></div>
          </div>
        ` : p}
        <div class="list-poster-wrapper">
          <div class="poster-container" id="poster-${e.id}">
            <div class="poster-inner">
              <img
                class="poster"
                src="${F(
      this.config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url,
      240
    )}"
                alt="${e.name}"
                width="76"
                height="114"
                loading="lazy"
                decoding="async"
                @load="${this._handleImageLoad}"
                @error="${this._handleImageError}"
              />
              <div class="poster-skeleton"></div>
              
              ${e.series_name && !s ? l`
            <div class="censor-bar list-bar ${this.isNextUpHighlight ? "highlight" : ""}">
              <span>${e.series_name}</span>
            </div>
              ` : p}
              
              ${this._renderNowPlayingOverlay(e)}
            </div>
          </div>
        </div>
        
        <div class="list-info">
          <div class="list-header">
            <div class="list-title-container">
              ${this.config.show_title !== !1 ? l`<h3 class="list-title" title="${e.name}">${e.name}</h3>` : p}
              ${w ? l`<p class="list-subtitle" title="${w}">${w}</p>` : p}
            </div>
            ${J ? l`
              <div class="list-badges ${M ? "cramped-badges" : ""}">
                ${a ? l`<span class="media-type-badge list-type-badge ${b}">${g}</span>` : p}
                ${t ? l`<span class="new-badge inline-badge">${d(this.hass?.locale?.language || this.hass?.language, "new")}</span>` : p}
                ${C && e.is_played ? l`<div class="status-badge watched inline-badge"><ha-icon icon="mdi:check-bold"></ha-icon></div>` : p}
                ${C && e.type === "Series" && (e.unplayed_count || 0) > 0 ? l`<div class="status-badge unplayed inline-badge">${e.unplayed_count}</div>` : p}
              </div>
            ` : p}
          </div>
          
          <div class="list-metadata">
            ${k.length > 0 ? l`
              <div class="idle-meta-row list-meta-row">
                ${k.map((S, L) => l`
                  ${L > 0 ? l`<span class="idle-dot meta-dot">•</span>` : p}
                  ${S}
                `)}
              </div>
            ` : p}

            ${P.length > 0 ? l`
              <div class="idle-meta-row list-meta-pills">
                ${P}
              </div>
            ` : p}
          </div>
          
          ${this.config.show_description_on_hover !== !1 && (e.description || e.overview) && !M ? l`<p class="list-description" title="${e.description || e.overview}">${e.description || e.overview}</p>` : p}

        </div>
      </div>
    `;
  }
  _renderMediaItem() {
    const e = this.item, t = Tt(e, this.config.new_badge_days || 0), i = this._getRating(e), a = this.config.show_media_type_badge !== !1, s = this._isItemPlaying(e), o = st(this.config), r = o.includes("year") && !!(e.year ?? (e.date_added ? new Date(e.date_added).getFullYear() : void 0)), n = !!(o.includes("date_added") && e.date_added), c = o.includes("rating"), h = o.includes("genres"), u = this.config.show_title !== !1, _ = u || r || n;
    return l`
      <div
        class="media-item ${s ? "playing" : ""}"
        style="${this._getPlayingAccentStyle(e, s)}"
        tabindex="0"
        role="button"
        aria-label="${e.name}"
        @mouseenter="${this._handleMouseEnter}"
        @mousedown="${this._handleMouseDown}"
        @mouseup="${this._handleMouseUp}"
        @mouseleave="${this._handleMouseLeave}"
        @focusin="${this._handleMouseEnter}"
        @focusout="${this._handleFocusOut}"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @touchcancel="${this._handleTouchEnd}"
        @keydown="${this._handleKeydown}"
        @contextmenu="${this._handleContextMenu}"
      >
        <div class="poster-container" id="poster-${e.id}">
          <div class="poster-inner">
            <img
              class="poster"
              src="${F(
      this.config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url,
      300
    )}"
              alt="${e.name}"
              width="140"
              height="210"
              loading="auto"
              decoding="async"
              @load="${this._handleImageLoad}"
              @error="${this._handleImageError}"
            />
            <div class="poster-skeleton"></div>
            
            ${a && !s ? l`
            <span class="media-type-badge ${e.series_name ? "series" : e.type === "Movie" ? "movie" : "series"}">
              ${e.series_name && e.season !== void 0 && e.episode !== void 0 ? `S${String(e.season).padStart(2, "0")}E${String(e.episode).padStart(2, "0")}` : e.type === "Movie" ? "Movie" : "Series"}
            </span>
          ` : p}

            ${e.series_name && !s ? l`
            <div class="censor-bar ${this.isNextUpHighlight ? "highlight" : ""}">
              <span>${e.series_name}</span>
            </div>
              ` : p}
            
            ${s ? p : this._renderStatusBadge(e, t)}
            
            ${c && i && !s ? l`
                  <span class="rating rating-pill">
                    <ha-icon icon="mdi:star"></ha-icon>
                    <span>${i.toFixed(1)}</span>
                  </span>
                ` : p}
            
            ${this._isRuntimeVisible() && e.runtime_minutes && !s ? l`
                  <span class="runtime genre-pill">
                    <span>${xe(e.runtime_minutes)}</span>
                  </span>
                ` : p}
            
            ${s ? p : l`
            <div class="hover-overlay">
              ${r ? l`<span class="overlay-year">${e.year ?? new Date(e.date_added).getFullYear()}</span>` : p}
              ${this.config.show_title !== !1 ? l`<h3 class="overlay-title" title="${e.name}">${e.name}</h3>` : p}
              ${h && e.genres && e.genres.length > 0 ? l`<span class="overlay-genres">${e.genres.slice(0, 3).join(", ")}</span>` : p}
              ${this.config.show_description_on_hover !== !1 && e.description ? l`<p class="overlay-description" title="${e.description}">${e.description}</p>` : p}
            </div>`}

            ${this._renderNowPlayingOverlay(e)}
          </div>
        </div>
        
        ${_ ? l`
          <div class="media-info-below">
            ${u ? l`<p class="media-title" title="${e.name}">${e.name}</p>` : p}
            ${r ? l`<p class="media-year">${e.year ?? new Date(e.date_added).getFullYear()}</p>` : p}
            ${n ? l`<p class="media-date-added">${Lt(e.date_added, this.hass?.locale?.language || this.hass?.language)}</p>` : p}
          </div>
        ` : p}
      </div>
    `;
  }
  _renderStatusBadge(e, t, i = !1) {
    const a = this.config.show_watched_status !== !1, s = i ? "inline-badge" : "";
    return a && e.is_played ? l`
        <div class="status-badge watched ${s}">
          <ha-icon icon="mdi:check-bold"></ha-icon>
        </div>
      ` : a && e.type === "Series" && (e.unplayed_count || 0) > 0 ? l`
        <div class="status-badge unplayed ${s}">
          ${e.unplayed_count}
        </div>
      ` : t ? l`<span class="new-badge ${s}">${d(this.hass?.locale?.language || this.hass?.language, "new")}</span>` : l``;
  }
  _renderNowPlayingOverlay(e) {
    if (!this.config.show_now_playing)
      return p;
    const t = yi(e, this.hass, this.config);
    if (!t)
      return p;
    const i = t.state === "paused", s = 2 * Math.PI * 18, o = s * (1 - this._longPressProgress);
    return l`
      <div 
        class="now-playing-overlay" 
        @click="${(r) => {
      r.stopPropagation(), this._handleRewind(t.entityId);
    }}"
        @mousedown="${this._stopPropagation}"
        @mouseup="${this._stopPropagation}"
        @touchstart="${this._stopPropagation}"
        @touchend="${this._stopPropagation}"
        @touchcancel="${this._stopPropagation}"
        role="button"
        tabindex="0"
      >
        <div class="now-playing-controls">
          <div 
            class="play-pause-wrapper ${this._stopPulse ? "stop-pulse" : ""}"
            @pointerdown="${(r) => {
      r.stopPropagation(), this._startLongPress(t.entityId);
    }}"
            @pointerup="${(r) => {
      r.stopPropagation(), this._endLongPress();
    }}"
            @pointerleave="${() => this._endLongPress()}"
            @pointercancel="${() => this._endLongPress()}"
            @contextmenu="${(r) => {
      r.preventDefault(), r.stopPropagation();
    }}"
          >
            ${this._rewindActive ? l`
              <ha-icon-button
                class="play-pause-btn spinning"
                .label=${d(this.hass?.locale?.language || this.hass?.language, "loading") || "Loading"}
              >
                <ha-icon icon="mdi:loading"></ha-icon>
              </ha-icon-button>
            ` : i ? l`
              <ha-icon-button
                class="play-pause-btn"
                .label=${d(this.hass?.locale?.language || this.hass?.language, "play") || "Play"}
                @click="${(r) => {
      if (r.stopPropagation(), this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handlePlayPause(t.entityId);
    }}"
              >
                <ha-icon icon="mdi:play"></ha-icon>
              </ha-icon-button>
            ` : l`
              <ha-icon-button
                class="play-pause-btn"
                .label=${d(this.hass?.locale?.language || this.hass?.language, "pause") || "Pause"}
                @click="${(r) => {
      if (r.stopPropagation(), this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handlePlayPause(t.entityId);
    }}"
              >
                <ha-icon icon="mdi:pause"></ha-icon>
              </ha-icon-button>
            `}
            ${this._longPressProgress > 0 ? l`
              <svg class="stop-ring" viewBox="0 0 40 40">
                <circle cx="20" cy="20" r="18"
                  stroke="#ef4444" stroke-width="2.5" fill="none"
                  stroke-dasharray="${s}"
                  stroke-dashoffset="${o}"
                  stroke-linecap="round"
                  transform="rotate(-90 20 20)" />
              </svg>
            ` : p}
          </div>
        </div>
      </div>
    `;
  }
  /* --- Helpers --- */
  _isItemPlaying(e) {
    return !!yi(e, this.hass, this.config);
  }
  _getRating(e) {
    if (this.config.rating_source === "imdb" && e.rating_imdb) {
      const t = parseFloat(e.rating_imdb);
      if (!isNaN(t)) return t;
    }
    if (this.config.rating_source === "tmdb" && e.rating_tmdb) {
      const t = parseFloat(e.rating_tmdb);
      if (!isNaN(t)) return t;
    }
    return e.rating ?? e.community_rating ?? null;
  }
  /* --- Event Handlers --- */
  _fireAction(e) {
    const t = new CustomEvent("jellyha-action", {
      detail: { type: e, item: this.item },
      bubbles: !0,
      composed: !0
    });
    this.dispatchEvent(t);
  }
  _startHoldTimer() {
    this._pressStartTime = Date.now(), this._isHoldActive = !1;
    const e = typeof window < "u" ? window.setTimeout : setTimeout;
    this._holdTimer = e(() => {
      this._isHoldActive = !0;
      const t = this.shadowRoot?.querySelector(`#poster-${this.item.id}`);
      t && (t.classList.add("hold-pulse"), setTimeout(() => {
        t.classList.remove("hold-pulse");
      }, 300)), this._dispatchHaptic("medium"), this._fireAction("hold");
    }, 500);
  }
  _clearHoldTimer() {
    this._holdTimer && (clearTimeout(this._holdTimer), this._holdTimer = void 0);
  }
  _handleMouseDown(e) {
    if (e.button !== 0) return;
    e.currentTarget.classList.add("active-press"), this._startHoldTimer();
  }
  _handleMouseUp(e) {
    e.currentTarget.classList.remove("active-press"), this._isHoldActive ? (e.preventDefault(), e.stopPropagation()) : Date.now() - this._pressStartTime < 500 && this._handleTap(), this._clearHoldTimer();
  }
  _handleMouseEnter() {
    this._isHovered = !0, this.item && this.config && this._ensurePosterAccentColor(this.item);
  }
  _handleFocusOut() {
    this._isHovered = !1;
  }
  _handleMouseLeave(e) {
    e.currentTarget.classList.remove("active-press"), this._isHovered = !1, this._clearHoldTimer();
  }
  _handleTap() {
    if ((this.config.double_tap_action || "none") === "none") {
      this._dispatchHaptic("light"), this._fireAction("click");
      return;
    }
    if (this._clickTimer)
      clearTimeout(this._clickTimer), this._clickTimer = void 0, this._dispatchHaptic("medium"), this._fireAction("double_tap");
    else {
      const t = typeof window < "u" ? window.setTimeout : setTimeout;
      this._clickTimer = t(() => {
        this._clickTimer = void 0, this._dispatchHaptic("light"), this._fireAction("click");
      }, 250);
    }
  }
  _handleContextMenu(e) {
    e.preventDefault(), e.stopPropagation();
  }
  _handleTouchStart(e) {
    e.touches.length > 0 && (this._itemTouchStartX = e.touches[0].clientX, this._itemTouchStartY = e.touches[0].clientY, e.currentTarget.classList.add("active-press")), this._startHoldTimer();
  }
  _handleTouchMove(e) {
    if (e.touches.length > 0) {
      const t = Math.abs(e.touches[0].clientX - this._itemTouchStartX), i = Math.abs(e.touches[0].clientY - this._itemTouchStartY);
      (t > 10 || i > 10) && (this._clearHoldTimer(), e.currentTarget.classList.remove("active-press"));
    }
  }
  _handleTouchEnd(e) {
    e.currentTarget.classList.remove("active-press"), this._clearHoldTimer();
    let i = 0;
    if (e.changedTouches.length > 0) {
      const a = e.changedTouches[0].clientX - this._itemTouchStartX, s = e.changedTouches[0].clientY - this._itemTouchStartY;
      i = Math.sqrt(a * a + s * s);
    }
    if (e.cancelable && e.preventDefault(), this._isHoldActive) {
      this._isHoldActive = !1;
      return;
    }
    i > 10 || this._handleTap();
  }
  _handleKeydown(e) {
    (e.key === "Enter" || e.key === " ") && (e.preventDefault(), this._fireAction("click"));
  }
  _handleImageLoad(e) {
    e.target.classList.add("loaded");
  }
  _handleImageError(e) {
    const t = e.target;
    t.style.opacity = "0", t.style.position = "absolute";
    const i = t.nextElementSibling;
    i && i.classList.contains("poster-skeleton") && i.classList.add("error");
  }
  /* --- Playback Control Handlers --- */
  _stopPropagation(e) {
    e.stopPropagation();
  }
  _handlePlayPause(e) {
    this.hass && (this._dispatchHaptic(), this.hass.callService("media_player", "media_play_pause", { entity_id: e }));
  }
  _handleStop(e) {
    this.hass && (this._dispatchHaptic(), Ea(this.hass, e, this.config));
  }
  _startLongPress(e) {
    this._longPressRaf && (cancelAnimationFrame(this._longPressRaf), this._longPressRaf = null), this._longPressConsumed = !1;
    const t = Date.now(), i = 800;
    this._dispatchHaptic("selection");
    const a = () => {
      const s = Date.now() - t;
      if (this._longPressProgress = Math.min(s / i, 1), this._longPressProgress >= 1) {
        this._longPressConsumed = !0, this._handleStop(e), this._dispatchHaptic("success"), typeof navigator < "u" && navigator.vibrate && navigator.vibrate(50), this._stopPulse = !0, setTimeout(() => {
          this._stopPulse = !1;
        }, 600), this._endLongPress();
        return;
      }
      this._longPressRaf = requestAnimationFrame(a);
    };
    this._longPressRaf = requestAnimationFrame(a);
  }
  _endLongPress() {
    this._longPressRaf && (cancelAnimationFrame(this._longPressRaf), this._longPressRaf = null), this._longPressProgress = 0;
  }
  _handleRewind(e) {
    this._rewindActive = !0, setTimeout(() => {
      this._rewindActive = !1;
    }, 2e3), this._dispatchHaptic();
    const t = this.hass.states[e];
    if (t && t.attributes.media_position) {
      const i = t.attributes.media_position, a = t.attributes.media_position_updated_at;
      let s = i;
      if (a) {
        const r = (/* @__PURE__ */ new Date()).getTime(), n = new Date(a).getTime(), c = (r - n) / 1e3;
        t.state === "playing" && (s += c);
      }
      const o = Math.max(0, s - 20);
      this.hass.callService("media_player", "media_seek", {
        entity_id: e,
        seek_position: o
      });
    }
  }
  _dispatchHaptic(e = "selection") {
    const t = new CustomEvent("haptic", {
      detail: e,
      bubbles: !0,
      composed: !0
    });
    this.dispatchEvent(t);
  }
  _renderMetaLine(e, t) {
    const i = st(this.config), a = i.includes("year"), s = this._isRuntimeVisible(), o = i.includes("date_added"), r = i.includes("rating"), n = i.includes("genres");
    let c = e.year;
    if (!c && e.date_added) {
      const x = new Date(e.date_added);
      isNaN(x.getFullYear()) || (c = x.getFullYear());
    }
    const h = a && c ? String(c) : "", u = s && e.runtime_minutes ? xe(e.runtime_minutes) : "", _ = o && e.date_added ? Lt(e.date_added, this.hass?.locale?.language || this.hass?.language) : "", m = r && t && !this._isItemPlaying(e) ? t.toFixed(1) : "", g = n && e.genres && e.genres.length > 0 ? e.genres.slice(0, 2) : [], b = [], y = [];
    for (const x of i)
      x === "year" && h ? b.push({ text: h, className: "meta-year" }) : x === "runtime" && u ? b.push({ text: u, className: "meta-runtime" }) : x === "date_added" && _ ? b.push({ text: _, className: "meta-date-added" }) : x === "rating" && m ? y.push(l`<span class="idle-rating-pill rating-pill"><ha-icon icon="mdi:star"></ha-icon><span>${m}</span></span>`) : x === "genres" && g.length > 0 && g.forEach((k) => y.push(l`<span class="genre-pill idle-genre-pill">${k}</span>`));
    const v = b.length > 0, w = y.length > 0;
    return !v && !w ? p : l`
      <div class="meta-line">
        ${v ? l`
          <div class="meta-text-row">
            ${b.map((x, k) => l`
              ${k > 0 ? l`<span class="idle-dot meta-dot">•</span>` : p}
              <span class="idle-meta-text meta-text ${x.className}">${x.text}</span>
            `)}
          </div>
        ` : p}
        ${w ? l`
          <div class="meta-pills-row">
            ${y}
          </div>
        ` : p}
      </div>
    `;
  }
  _isRuntimeVisible() {
    const e = this.config?.media_type, t = this.config?.tv_content || "series";
    return e === "series" && t === "series" ? !1 : st(this.config).includes("runtime");
  }
  _renderFeaturedHero() {
    const e = this.item, t = Tt(e, this.config.new_badge_days || 0), i = this._getRating(e), a = this.config.show_media_type_badge !== !1, s = this._isItemPlaying(e), o = this.config.show_title !== !1;
    return l`
      <div
        class="media-item featured-hero ${s ? "playing" : ""}"
        style="${this._getPlayingAccentStyle(e, s)}"
        tabindex="0"
        role="button"
        aria-label="${e.name}"
        @mouseenter="${this._handleMouseEnter}"
        @mousedown="${this._handleMouseDown}"
        @mouseup="${this._handleMouseUp}"
        @mouseleave="${this._handleMouseLeave}"
        @focusin="${this._handleMouseEnter}"
        @focusout="${this._handleFocusOut}"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @touchcancel="${this._handleTouchEnd}"
        @keydown="${this._handleKeydown}"
        @contextmenu="${this._handleContextMenu}"
      >
        <div class="poster-container featured-hero-poster" id="poster-${e.id}">
          <div class="poster-inner">
            <img
              class="poster"
              src="${F(
      this.config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url,
      600
    )}"
              alt="${e.name}"
              width="240"
              height="360"
              loading="auto"
              decoding="async"
              @load="${this._handleImageLoad}"
              @error="${this._handleImageError}"
            />
            <div class="poster-skeleton"></div>

            ${a && !s ? l`
                <span class="media-type-badge ${e.series_name ? "series" : e.type === "Movie" ? "movie" : "series"}">
                  ${e.series_name && e.season != null && e.episode != null && !isNaN(Number(e.season)) && !isNaN(Number(e.episode)) ? `S${String(Number(e.season)).padStart(2, "0")}E${String(Number(e.episode)).padStart(2, "0")}` : e.type === "Movie" ? "MOVIE" : "SERIES"}
                </span>
              ` : p}

            ${s ? p : this._renderStatusBadge(e, t)}

            ${e.series_name && !s ? l`
                <div class="censor-bar ${this.isNextUpHighlight ? "highlight" : ""}">
                  <span>${e.series_name}</span>
                </div>
              ` : p}

            ${s ? p : l`
                <div class="featured-hero-scrim">
                  ${o ? l`<h3 class="featured-hero-title" title="${e.name}">${e.name}</h3>` : p}
                  ${o && e.series_name && e.name !== e.series_name ? l`<p class="featured-hero-subtitle" title="${e.series_name}">${e.series_name}</p>` : p}
                  ${this._renderMetaLine(e, i)}
                </div>
              `}

            ${this._renderNowPlayingOverlay(e)}
          </div>
        </div>
      </div>
    `;
  }
  _renderFeaturedQueue() {
    return this._renderListItem();
  }
};
ee.styles = Ni;
se([
  B({ attribute: !1 })
], ee.prototype, "hass", 2);
se([
  B({ attribute: !1 })
], ee.prototype, "config", 2);
se([
  B({ attribute: !1 })
], ee.prototype, "item", 2);
se([
  B({ type: String })
], ee.prototype, "layout", 2);
se([
  B({ type: Boolean })
], ee.prototype, "isNextUpHighlight", 2);
se([
  B({ type: Boolean })
], ee.prototype, "isCramped", 2);
se([
  f()
], ee.prototype, "_rewindActive", 2);
se([
  f()
], ee.prototype, "_longPressProgress", 2);
se([
  f()
], ee.prototype, "_stopPulse", 2);
se([
  f()
], ee.prototype, "_playingAccentColor", 2);
se([
  f()
], ee.prototype, "_isHovered", 2);
ee = se([
  ae("jellyha-media-item")
], ee);
var Na = Object.defineProperty, Ua = Object.getOwnPropertyDescriptor, U = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Ua(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Na(t, i, s), s;
};
const Ba = "1.9.0";
console.info(
  `%c JELLYHA-LIBRARY-CARD %c v${Ba} `,
  "color: white; background: #00a4dc; font-weight: bold;",
  "color: #00a4dc; background: white; font-weight: bold;"
);
typeof window < "u" && (window.customCards = window.customCards || [], window.customCards.some((e) => e.type === "jellyha-library-card") || window.customCards.push({
  type: "jellyha-library-card",
  name: "JellyHA Library",
  description: "Display media from Jellyfin",
  preview: !0
}));
const xi = {
  title: "",
  layout: "carousel",
  media_type: "both",
  tv_content: "series",
  items_per_page: 3,
  max_pages: 5,
  auto_swipe_interval: 0,
  // 0 = disabled, otherwise seconds
  columns: 2,
  show_title: !0,
  show_year: !0,
  show_runtime: !0,
  show_ratings: !0,
  show_media_type_badge: !0,
  show_genres: !0,
  show_description_on_hover: !0,
  enable_pagination: !0,
  show_pagination_dots: !0,
  horizontal_alignment: "center",
  show_date_added: !1,
  rating_source: "auto",
  new_badge_days: 3,
  theme: "auto",
  show_watched_status: !0,
  click_action: "more-info",
  hold_action: "jellyfin",
  double_tap_action: "none",
  default_cast_device: "",
  default_client_device: "",
  show_now_playing: !0,
  use_series_image: !1,
  show_search: !1,
  show_roulette: !1,
  show_card_backdrop: !0,
  featured_queue_backdrop: !0,
  show_spotlight: !0,
  filter_favorites: !1,
  status_filter: "all",
  filter_newly_added: !1,
  sort_option: "date_added_desc"
};
function Ne(e, t, i) {
  const a = new CustomEvent(t, {
    bubbles: !0,
    composed: !0,
    detail: i
  });
  e.dispatchEvent(a);
}
let R = class extends G {
  constructor() {
    super(), this._currentPage = 0, this._itemsPerPage = 5, this._pressStartTime = 0, this._isHoldActive = !1, this._rewindActive = !1, this._items = [], this._lastUpdate = "", this._rouletteItemsCache = null, this._searchQuery = "", this._searchGenre = "", this._touchStartX = 0, this._touchStartY = 0, this._isOverscrolling = !1, this._elasticAnchorX = 0, this._itemTouchStartX = 0, this._itemTouchStartY = 0, this._containerWidth = 0, this.LIST_ITEM_MIN_WIDTH = 300, this.FEATURED_QUEUE_ITEM_MIN_WIDTH = 200, this._effectiveListColumns = 1, this._isFeaturedCramped = !1, this._isSwiping = !1, this._autoSwipePaused = !1, this._lastFrameTime = 0, this._scrollAccumulator = 0, this._scrollProgress = 0, this._hasScrollableContent = !1, this.SCROLL_INDICATOR_DOTS = 5, this._handleMouseEnter = () => {
      this._autoSwipePaused = !0;
    }, this._handleMouseLeave = () => {
      this._autoSwipePaused = !1;
    }, this._handleTouchStartInteraction = () => {
      this._autoSwipePaused = !0;
    }, this._handleTouchEndInteraction = () => {
      setTimeout(() => {
        this._autoSwipePaused = !1;
      }, 2e3);
    }, this._handleItemDeleted = (e) => {
      const i = e.detail?.itemId;
      if (i && this._items && this._items.length > 0) {
        const a = this._items.length;
        if (this._items = this._items.filter((s) => s.id !== i), this._items.length !== a) {
          this._mostRecentNextUpItemId === i && (this._mostRecentNextUpItemId = this._items[0]?.id);
          const s = this._getTotalPages();
          this._currentPage >= s && s > 0 && (this._currentPage = Math.max(0, s - 1)), this.requestUpdate();
        }
      }
    }, this._onDotClick = this._onDotClick.bind(this), this._handleTouchStart = this._handleTouchStart.bind(this), this._handleTouchMove = this._handleTouchMove.bind(this), this._handleTouchEnd = this._handleTouchEnd.bind(this), this._handlePointerDown = this._handlePointerDown.bind(this), this._handlePointerMove = this._handlePointerMove.bind(this), this._handlePointerUp = this._handlePointerUp.bind(this), this._handleScroll = this._handleScroll.bind(this);
  }
  connectedCallback() {
    super.connectedCallback(), this._setupResizeHandler(), this.addEventListener("mouseenter", this._handleMouseEnter), this.addEventListener("mouseleave", this._handleMouseLeave), this.addEventListener("touchstart", this._handleTouchStartInteraction, { passive: !0 }), this.addEventListener("touchend", this._handleTouchEndInteraction), this._setupAutoSwipe(), typeof window < "u" && window.addEventListener("jellyha-item-deleted", this._handleItemDeleted);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._resizeObserver?.disconnect(), this._resizeHandler && window.removeEventListener("resize", this._resizeHandler), this.removeEventListener("mouseenter", this._handleMouseEnter), this.removeEventListener("mouseleave", this._handleMouseLeave), this.removeEventListener("touchstart", this._handleTouchStartInteraction), this.removeEventListener("touchend", this._handleTouchEndInteraction), this._clearAutoSwipe(), typeof window < "u" && window.removeEventListener("jellyha-item-deleted", this._handleItemDeleted);
  }
  _setupAutoSwipe() {
    this._clearAutoSwipe();
    const e = this._config?.auto_swipe_interval;
    !e || e <= 0 || (this._config.enable_pagination !== !1 || this._config.layout === "featured" ? this._autoSwipeTimer = window.setInterval(() => {
      this._autoSwipePaused || this._handleAutoSwipePage();
    }, e * 1e3) : this._startContinuousScroll());
  }
  _clearAutoSwipe() {
    this._autoSwipeTimer && (clearInterval(this._autoSwipeTimer), this._autoSwipeTimer = void 0), this._animationFrameId && (cancelAnimationFrame(this._animationFrameId), this._animationFrameId = void 0);
  }
  /* Continuous Scroll Logic */
  _startContinuousScroll() {
    const e = (t) => {
      this._lastFrameTime || (this._lastFrameTime = t);
      const i = t - this._lastFrameTime;
      if (this._lastFrameTime = t, !this._autoSwipePaused && this._config.auto_swipe_interval) {
        const a = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
        if (a) {
          const { scrollLeft: s, scrollWidth: o, clientWidth: r } = a;
          Math.abs(this._scrollAccumulator - s) > 10 && (this._scrollAccumulator = s);
          const c = r / (this._config.auto_swipe_interval * 1e3) * i, h = o / 2;
          this._scrollAccumulator += c, this._scrollAccumulator >= h ? (this._scrollAccumulator = this._scrollAccumulator - h, a.scrollLeft = this._scrollAccumulator) : a.scrollLeft = this._scrollAccumulator;
        }
      }
      this._animationFrameId = requestAnimationFrame(e);
    };
    this._animationFrameId = requestAnimationFrame(e);
  }
  /* Helper to get items per page based on layout */
  _getEffectiveItemsPerPage() {
    if (this._config?.layout === "featured") {
      const e = Math.max(1, this._config.columns || 1), t = Math.max(2, Math.min(3, this._config.rows || 3));
      return 1 + e * t;
    }
    return this._config?.items_per_page || this._itemsPerPage;
  }
  /* Pagination Auto Swipe Logic */
  async _handleAutoSwipePage() {
    const e = this._items || [], t = this._getEffectiveItemsPerPage(), i = this._config.max_pages || 10, a = Math.min(Math.ceil(e.length / t), i);
    this._currentPage >= a - 1 ? await this._animatePageChange("next", () => {
      this._currentPage = 0;
    }) : this._nextPage();
  }
  /* Pagination Handlers */
  async _nextPage() {
    if (!this._config?.entity || !this.hass || !this.hass.states[this._config.entity]) return;
    const t = this._filterItems(this._items || []), i = this._getEffectiveItemsPerPage(), a = this._config.max_pages || 10, s = Math.min(Math.ceil(t.length / i), a);
    this._currentPage < s - 1 && await this._animatePageChange("next", () => {
      this._currentPage++;
    });
  }
  async _prevPage() {
    this._currentPage > 0 && await this._animatePageChange("prev", () => {
      this._currentPage--;
    });
  }
  /**
   * Helper to set scroll position after page change
   */
  _setScrollPosition(e) {
    const t = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
    t && (e === "start" ? t.scrollLeft = 0 : t.scrollLeft = t.scrollWidth);
  }
  /**
   * Helper to animate page changes (Slide & Fade)
   **/
  async _animatePageChange(e, t) {
    const i = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
    if (!i) {
      t();
      return;
    }
    const a = e === "next" ? "-30px" : "30px";
    i.style.transition = "transform 0.2s ease-out, opacity 0.2s ease-out", i.style.transform = `translateX(${a})`, i.style.opacity = "0", await new Promise((o) => setTimeout(o, 200)), t(), await this.updateComplete, this._setScrollPosition(e === "next" ? "start" : "end");
    const s = e === "next" ? "30px" : "-30px";
    i.style.transition = "none", i.style.opacity = "0", i.style.transform = `translateX(${s})`, i.offsetHeight, i.style.transition = "transform 0.25s ease-out, opacity 0.25s ease-out", i.style.transform = "translateX(0)", i.style.opacity = "1", await new Promise((o) => setTimeout(o, 250)), i.style.transition = "", i.style.transform = "", i.style.opacity = "";
  }
  /**
   * Helper to get total pages (used for elastic check)
   */
  _getTotalPages() {
    if (!this._config?.entity || !this.hass || !this.hass.states[this._config.entity]) return 1;
    const t = this._filterItems(this._items || []), i = this._getEffectiveItemsPerPage(), a = this._config.max_pages || 10;
    return Math.min(Math.ceil(t.length / i), a);
  }
  // Touch/Swipe handlers
  _handleTouchStart(e) {
    this._touchStartX = e.touches[0].clientX, this._touchStartY = e.touches[0].clientY, this._isSwiping = !1, this._isOverscrolling = !1, this._elasticAnchorX = 0;
  }
  _handleTouchMove(e) {
    if (!this._touchStartX) return;
    const t = e.touches[0].clientX - this._touchStartX, i = e.touches[0].clientY - this._touchStartY;
    if (Math.abs(t) > Math.abs(i)) {
      const a = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
      if (a && Math.abs(t) > 0) {
        const { scrollLeft: s, scrollWidth: o, clientWidth: r } = a, n = o - r, c = s <= 5, h = s >= n - 5, u = this._config.show_pagination !== !1;
        let _ = !1;
        if (u) {
          const m = this._getTotalPages();
          c && t > 0 && this._currentPage === 0 && (_ = !0), h && t < 0 && this._currentPage >= m - 1 && (_ = !0);
        } else
          c && t > 0 && (_ = !0), h && t < 0 && (_ = !0);
        if (_) {
          this._isOverscrolling || (this._isOverscrolling = !0, this._elasticAnchorX = t), e.cancelable && e.preventDefault();
          const m = 0.3, g = t - this._elasticAnchorX;
          a.style.transition = "none", a.style.transform = `translateX(${g * m}px)`;
          return;
        }
      }
      Math.abs(t) > 30 && (this._isSwiping = !0);
    }
  }
  _handleTouchEnd(e) {
    if (this._isOverscrolling) {
      const s = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
      s && (s.style.transition = "transform 0.4s cubic-bezier(0.25, 0.8, 0.5, 1)", s.style.transform = ""), this._isOverscrolling = !1, this._elasticAnchorX = 0, this._touchStartX = 0, this._isSwiping = !1;
      return;
    }
    if (!this._isSwiping) {
      this._touchStartX = 0;
      return;
    }
    if (this._config.show_pagination === !1) {
      this._touchStartX = 0, this._isSwiping = !1;
      return;
    }
    const t = e.changedTouches[0].clientX - this._touchStartX, i = 50, a = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
    if (t < -i)
      if (a) {
        const { scrollLeft: s, scrollWidth: o, clientWidth: r } = a;
        s + r >= o - 10 && this._nextPage();
      } else
        this._nextPage();
    else t > i && (a ? a.scrollLeft <= 10 && this._prevPage() : this._prevPage());
    this._touchStartX = 0, this._isSwiping = !1;
  }
  // Pointer events for Android Companion App (uses same logic as touch)
  // Pointer events for Android Companion App (uses same logic as touch)
  _handlePointerDown(e) {
    e.pointerType !== "mouse" && (this._touchStartX = e.clientX, this._touchStartY = e.clientY, this._isSwiping = !1, this._isOverscrolling = !1, this._elasticAnchorX = 0, e.target.setPointerCapture?.(e.pointerId));
  }
  _handlePointerMove(e) {
    if (e.pointerType === "mouse" || !this._touchStartX) return;
    const t = e.clientX - this._touchStartX, i = e.clientY - this._touchStartY;
    if (Math.abs(t) > Math.abs(i)) {
      const a = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
      if (a && Math.abs(t) > 0) {
        const { scrollLeft: s, scrollWidth: o, clientWidth: r } = a, n = o - r, c = s <= 5, h = s >= n - 5, u = this._config.show_pagination !== !1;
        let _ = !1;
        if (u) {
          const m = this._getTotalPages();
          c && t > 0 && this._currentPage === 0 && (_ = !0), h && t < 0 && this._currentPage >= m - 1 && (_ = !0);
        } else
          c && t > 0 && (_ = !0), h && t < 0 && (_ = !0);
        if (_) {
          this._isOverscrolling || (this._isOverscrolling = !0, this._elasticAnchorX = t), e.cancelable && e.preventDefault();
          const m = 0.3, g = t - this._elasticAnchorX;
          a.style.transition = "none", a.style.transform = `translateX(${g * m}px)`;
          return;
        }
      }
      Math.abs(t) > 30 && (this._isSwiping = !0);
    }
  }
  _handlePointerUp(e) {
    if (e.target.releasePointerCapture?.(e.pointerId), this._isOverscrolling) {
      const s = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
      s && (s.style.transition = "transform 0.4s cubic-bezier(0.25, 0.8, 0.5, 1)", s.style.transform = ""), this._isOverscrolling = !1, this._elasticAnchorX = 0, this._touchStartX = 0, this._isSwiping = !1;
      return;
    }
    if (e.pointerType === "mouse" || !this._isSwiping) {
      this._touchStartX = 0;
      return;
    }
    if (this._config.show_pagination === !1) {
      this._touchStartX = 0, this._isSwiping = !1;
      return;
    }
    const t = e.clientX - this._touchStartX, i = 50, a = this.shadowRoot?.querySelector(".carousel, .grid-wrapper, .list-wrapper, .featured-wrapper");
    if (t < -i)
      if (a) {
        const { scrollLeft: s, scrollWidth: o, clientWidth: r } = a;
        s + r >= o - 10 && this._nextPage();
      } else
        this._nextPage();
    else t > i && (a ? a.scrollLeft <= 10 && this._prevPage() : this._prevPage());
    this._touchStartX = 0, this._isSwiping = !1;
  }
  // Scroll handler for elastic dot indicator
  _handleScroll(e) {
    const t = e.target, i = t.scrollWidth, a = t.clientWidth, s = t.scrollLeft, o = i > a + 10;
    if (o !== this._hasScrollableContent && (this._hasScrollableContent = o), o) {
      let r = 0;
      const n = this._config.enable_pagination === !1 && (this._config.auto_swipe_interval || 0) > 0;
      if (n) {
        const c = i / 2;
        r = s / c;
      } else {
        const c = i - a;
        r = s / c;
      }
      !n && (i - a - s < 10 || r > 0.98) && (r = 1), (s < 10 || r < 0.02) && (r = 0), r = Math.min(1, Math.max(0, r)), this._scrollProgress = r;
    }
  }
  // Render scroll indicator for non-paginated scrollable content
  _renderScrollIndicator() {
    if (!this._hasScrollableContent || this._config.show_pagination_dots === !1) return l``;
    const e = this.SCROLL_INDICATOR_DOTS, t = this._scrollProgress, i = Math.round(t * (e - 1));
    return l`
      <div class="scroll-indicator">
        ${Array.from({ length: e }, (a, s) => {
      const o = s === i, r = s === 0 && t < 0.1 || s === e - 1 && t > 0.9;
      return l`
        <span 
          class="scroll-dot ${o ? "active" : ""} ${r ? "pill" : ""}"
        ></span>
      `;
    })}
      </div>
    `;
  }
  _setupResizeHandler() {
    this._resizeHandler = () => {
      const t = this.getBoundingClientRect().width;
      if (t === 0) return;
      const i = Math.max(0, t - 32);
      if (i !== this._containerWidth) {
        this._containerWidth = i;
        const s = Math.max(2, Math.floor(i / 160));
        if (s !== this._itemsPerPage && (this._itemsPerPage = s, this.requestUpdate()), this._updateEffectiveListColumns(i), this._config && this._config.layout === "featured") {
          const o = Math.max(1, this._config.columns || 1);
          let r;
          const n = this.shadowRoot?.querySelector(".featured-side");
          n && n.clientWidth > 0 ? r = (n.clientWidth - (o - 1) * 10) / o : r = ((i < 500 ? i : Math.max(0, i - 266)) - (o - 1) * 10) / o;
          const c = o >= 3 || r < this.FEATURED_QUEUE_ITEM_MIN_WIDTH;
          c !== this._isFeaturedCramped && (this._isFeaturedCramped = c, this.requestUpdate());
        }
      }
    };
    try {
      this._resizeObserver = new ResizeObserver(() => {
        this._resizeHandler && window.requestAnimationFrame(() => this._resizeHandler());
      }), this._resizeObserver.observe(this);
    } catch (e) {
      console.warn("ResizeObserver not supported, falling back to window resize", e);
    }
    window.addEventListener("resize", this._resizeHandler), this._resizeHandler();
  }
  _updateEffectiveListColumns(e) {
    if (!this._config) return;
    const t = this._config.columns || 1;
    if (t > 1) {
      const i = Math.max(1, Math.floor(e / this.LIST_ITEM_MIN_WIDTH)), a = Math.min(t, i);
      a !== this._effectiveListColumns && (this._effectiveListColumns = a, this.requestUpdate());
    } else this._effectiveListColumns !== 1 && (this._effectiveListColumns = 1, this.requestUpdate());
  }
  _handleDotClick(e) {
    e !== this._currentPage && (this._currentPage = e, this.requestUpdate());
  }
  _onDotClick(e) {
    e.stopPropagation(), e.preventDefault();
    const t = e.currentTarget, i = parseInt(t.dataset.page || "0", 10);
    this._handleDotClick(i);
  }
  /**
   * Set card configuration
   */
  setConfig(e) {
    if (!e.entity)
      throw new Error("Please define an entity");
    this._config = { ...xi, ...e }, this._containerWidth > 0 ? this._updateEffectiveListColumns(this._containerWidth) : this._effectiveListColumns = this._config.columns || 1;
  }
  /**
   * Return the card editor element
   */
  static getConfigElement() {
    return document.createElement("jellyha-library-editor");
  }
  /**
   * Return default stub config for card picker
   */
  static getStubConfig() {
    return {
      entity: "sensor.jellyha_library",
      ...xi
    };
  }
  /**
   * Get card size for layout
   */
  getCardSize() {
    return this._config?.layout === "list" || this._config?.layout === "featured" ? 5 : 3;
  }
  getLayoutOptions() {
    return {
      grid_rows: 6,
      grid_columns: 12
    };
  }
  getGridOptions() {
    return {
      columns: 12,
      rows: 6,
      min_columns: 12,
      min_rows: 4
    };
  }
  /**
   * Determine if component should update
   */
  shouldUpdate(e) {
    if (!this._config)
      return !1;
    if (e.has("_currentPage") || e.has("_itemsPerPage") || e.has("_items") || e.has("_error") || e.has("_searchQuery") || e.has("_searchGenre") || e.has("_isFeaturedCramped") || e.has("_scrollProgress") || e.has("_hasScrollableContent"))
      return !0;
    if (e.has("hass")) {
      const t = e.get("hass");
      if (t) {
        const i = t.states[this._config.entity], a = this.hass.states[this._config.entity], s = /* @__PURE__ */ new Set([
          ...vi(this.hass, this._config),
          ...vi(t, this._config)
        ]);
        for (const o of s)
          if (t.states[o] !== this.hass.states[o])
            return !0;
        return i !== a;
      }
    }
    return e.has("_config");
  }
  /**
   * Fetch items from WebSocket
   */
  async _fetchItems() {
    if (!(!this._config || !this.hass || !this.hass.states[this._config.entity])) {
      this._error = void 0;
      try {
        let t;
        if (this._config.media_type === "next_up")
          t = await this.hass.callWS({
            type: "jellyha/get_user_next_up",
            entity_id: this._config.entity,
            server_entity_id: this._config.entity
          });
        else if ((this._config.media_type === "series" || this._config.media_type === "both" || !this._config.media_type) && this._config.tv_content === "episodes") {
          const i = this._config.media_type === "series" ? ["Episode"] : ["Movie", "Episode"];
          t = await this.hass.callWS({
            type: "jellyha/get_latest_items",
            entity_id: this._config.entity,
            server_entity_id: this._config.entity,
            item_types: i
          });
        } else
          t = await this.hass.callWS({
            type: "jellyha/get_items",
            entity_id: this._config.entity,
            server_entity_id: this._config.entity
          });
        t && t.items ? (this._items = t.items, this._config.media_type === "next_up" && this._items.length > 0 ? this._mostRecentNextUpItemId = this._items[0].id : this._mostRecentNextUpItemId = void 0) : (this._items = [], this._mostRecentNextUpItemId = void 0);
      } catch (t) {
        console.error("Error fetching JellyHA items:", t), this._error = `Error fetching items: ${t}`;
      }
    }
  }
  /**
   * Called after update - check for scrollable content and fetch data
   */
  updated(e) {
    if (super.updated(e), e.has("hass") || e.has("_config")) {
      const t = this.hass?.states[this._config?.entity];
      if (t) {
        const i = t.attributes.entry_id, a = t.attributes.last_updated;
        let s = !1;
        if (a !== this._lastUpdate || this._items.length === 0 && i)
          this._lastUpdate = a, s = !0;
        else if (e.has("_config")) {
          const o = e.get("_config");
          o && (o.media_type !== this._config?.media_type || o.tv_content !== this._config?.tv_content || o.entity !== this._config?.entity) && (s = !0);
        }
        s && this._fetchItems();
      }
      if (this._config?.layout === "featured") {
        const i = Math.max(1, this._config.columns || 1), a = this.shadowRoot?.querySelector(".featured-side");
        if (a && a.clientWidth > 0) {
          const s = (a.clientWidth - (i - 1) * 10) / i;
          this._isFeaturedCramped = i >= 3 || s < this.FEATURED_QUEUE_ITEM_MIN_WIDTH;
        } else
          this._isFeaturedCramped = i >= 3;
      }
    }
    this._config.enable_pagination || requestAnimationFrame(() => {
      const t = this.shadowRoot?.querySelector(".carousel.scrollable, .grid-wrapper, .list-wrapper");
      if (t) {
        const i = t.scrollWidth > t.clientWidth + 10;
        i !== this._hasScrollableContent && (this._hasScrollableContent = i);
      }
    });
  }
  /**
   * Render the card
   */
  render() {
    if (!this._config || !this.hass)
      return l``;
    if (!this.hass.states[this._config.entity])
      return this._renderError(`Entity not found: ${this._config.entity}`);
    if (this._error)
      return this._renderError(this._error);
    const t = this._filterItems(this._items || []), i = this._getRouletteButtonPlacement();
    return l`
      <ha-card>
        ${this._config.show_spotlight !== !1 ? l`<div class="card-spotlight" aria-hidden="true"></div>` : p}
        <div class="card-inner">
            ${this._config.title ? l`
                  <div class="card-header">
                    <h2>${this._config.title}</h2>
                    ${i === "header" ? this._renderRouletteTriggerButton() : p}
                  </div>
                ` : p}
            ${this._config.show_search ? this._renderSearchBar(t, i === "search") : p}
            <div class="card-content">
              ${t.length === 0 ? this._renderEmpty() : this._renderLayout(t)}
            </div>
        </div>
        ${i === "floating" ? this._renderRouletteFloatingButton() : p}
        <jellyha-item-details-modal .hass=${this.hass}></jellyha-item-details-modal>
      </ha-card>
    `;
  }
  /**
   * Filter items based on config
   */
  _filterItems(e) {
    let t = e;
    if (this._searchQuery) {
      const o = this._searchQuery.toLowerCase();
      t = t.filter((r) => r.name.toLowerCase().includes(o));
    }
    this._searchGenre && (t = t.filter((o) => o.genres && o.genres.includes(this._searchGenre))), this._config.media_type === "movies" ? t = t.filter((o) => o.type === "Movie") : this._config.media_type === "series" ? this._config.tv_content === "episodes" ? t = t.filter((o) => o.type === "Episode") : t = t.filter((o) => o.type === "Series") : this._config.media_type === "both" || !this._config.media_type ? this._config.tv_content === "episodes" ? t = t.filter((o) => o.type === "Movie" || o.type === "Episode") : t = t.filter((o) => o.type !== "Episode") : this._config.media_type, this._config.filter_favorites && (t = t.filter((o) => o.is_favorite === !0));
    const i = this._config.status_filter || "all";
    if (i === "unwatched" ? t = t.filter((o) => !o.is_played) : i === "watched" && (t = t.filter((o) => o.is_played === !0)), this._config.filter_newly_added && (t = t.filter((o) => Tt(o, this._config.new_badge_days || 0))), this._config.media_type === "next_up") {
      const o = this._config.max_pages;
      if (o != null && o > 0) {
        const r = this._getEffectiveItemsPerPage() * o;
        t = t.slice(0, r);
      }
      return t;
    }
    const a = this._config.sort_option || "date_added_desc";
    t.sort((o, r) => {
      switch (a) {
        case "date_added_asc":
          return (o.date_added || "").localeCompare(r.date_added || "");
        case "date_added_desc":
          return (r.date_added || "").localeCompare(o.date_added || "");
        case "title_asc":
          return (o.name || "").localeCompare(r.name || "");
        case "title_desc":
          return (r.name || "").localeCompare(o.name || "");
        case "year_asc":
          return (o.year || 0) - (r.year || 0);
        case "year_desc":
          return (r.year || 0) - (o.year || 0);
        case "last_played_asc":
          return (o.last_played_date || "").localeCompare(r.last_played_date || "");
        case "last_played_desc":
          return (r.last_played_date || "").localeCompare(o.last_played_date || "");
        default:
          return 0;
      }
    });
    const s = this._config.max_pages;
    if (s != null && s > 0) {
      const o = this._getEffectiveItemsPerPage() * s;
      t = t.slice(0, o);
    }
    return t;
  }
  /**
   * Render media item action handler
   */
  _handleItemAction(e) {
    const { type: t, item: i } = e.detail;
    this._performAction(i, t);
  }
  /**
   * Render layout based on config
   */
  _renderLayout(e) {
    const t = this._config.layout || "carousel", i = this._config.enable_pagination !== !1;
    return t === "carousel" ? this._renderCarousel(e, i) : t === "list" ? this._renderList(e, i) : t === "grid" ? this._renderGrid(e, i) : t === "featured" ? this._renderFeatured(e, i) : l`
      <div class="${t}">
        ${e.map((a) => l`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${a}
                .layout=${"grid"}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
        `)}
      </div>
    `;
  }
  /**
   * Render carousel with optional pagination
   */
  _renderCarousel(e, t) {
    const i = this._config.items_per_page || this._itemsPerPage, a = this._config.max_pages, s = a ? Number(a) : 0, o = s > 0 ? s : 1 / 0, r = this._useRouletteTile(), n = r ? e.length + 1 : e.length, c = Math.min(Math.ceil(n / i), o), h = !t && (this._config.auto_swipe_interval || 0) > 0;
    let u;
    if (t)
      if (r)
        if (this._currentPage === 0)
          u = e.slice(0, Math.max(0, i - 1));
        else {
          const _ = this._currentPage * i - 1;
          u = e.slice(_, _ + i);
        }
      else {
        const _ = this._currentPage * i;
        u = e.slice(_, _ + i);
      }
    else
      u = h ? [...e, ...e] : e;
    return l`
      <div 
        class="carousel-wrapper ${this._config.horizontal_alignment !== "left" ? "align-center" : ""}"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div 
          class="carousel ${t ? "paginated" : "scrollable"}"
          @scroll="${t ? p : this._handleScroll}"
        >
          ${this._useRouletteTile() && (!t || this._currentPage === 0) ? this._renderRouletteTile() : p}
          ${u.map((_) => l`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${_}
                .layout=${"grid"}
                .isNextUpHighlight=${this._config.media_type === "next_up" && _.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
          `)}
        </div>
        ${t && c > 1 ? this._renderPagination(c) : p}
        ${t ? p : this._renderScrollIndicator()}
      </div>
    `;
  }
  /**
   * Render list with optional pagination
   */
  _renderList(e, t) {
    const i = this._config.items_per_page || this._itemsPerPage, a = this._config.max_pages, s = a ? Number(a) : 0, o = s > 0 ? s : 1 / 0, r = this._useRouletteTile(), n = r ? e.length + 1 : e.length, c = Math.min(Math.ceil(n / i), o), h = !t && (this._config.auto_swipe_interval || 0) > 0;
    let u;
    if (t)
      if (r)
        if (this._currentPage === 0)
          u = e.slice(0, Math.max(0, i - 1));
        else {
          const g = this._currentPage * i - 1;
          u = e.slice(g, g + i);
        }
      else {
        const g = this._currentPage * i;
        u = e.slice(g, g + i);
      }
    else
      u = h ? [...e, ...e] : e;
    const _ = this._effectiveListColumns, m = _ === 1;
    return l`
      <div 
        class="list-wrapper"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div 
          class="list ${t ? "paginated" : ""} ${m ? "single-column" : ""}"
          style="--jf-list-columns: ${_}"
        >
          ${u.map((g) => l`
            <jellyha-media-item
                .hass=${this.hass}
                .config=${this._config}
                .item=${g}
                .layout=${"list"}
                .isNextUpHighlight=${this._config.media_type === "next_up" && g.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
            ></jellyha-media-item>
          `)}
        </div>
        ${t && c > 1 ? this._renderPagination(c) : p}
      </div>
    `;
  }
  /**
   * Render grid with optional pagination
   */
  _renderGrid(e, t) {
    const i = this._config.items_per_page || this._itemsPerPage, a = this._config.max_pages, s = a ? Number(a) : 0, o = s > 0 ? s : 1 / 0, r = this._useRouletteTile(), n = r ? e.length + 1 : e.length, c = Math.min(Math.ceil(n / i), o), h = !t && (this._config.auto_swipe_interval || 0) > 0;
    let u;
    if (t)
      if (r)
        if (this._currentPage === 0)
          u = e.slice(0, Math.max(0, i - 1));
        else {
          const b = this._currentPage * i - 1;
          u = e.slice(b, b + i);
        }
      else {
        const b = this._currentPage * i;
        u = e.slice(b, b + i);
      }
    else
      u = h ? [...e, ...e] : e;
    const _ = this._config.columns || 1, m = _ === 1, g = !t && (this._config.auto_swipe_interval || 0) > 0;
    return l`
      <div class="grid-outer">
        <div 
          class="grid-wrapper"
          @touchstart="${this._handleTouchStart}"
          @touchmove="${this._handleTouchMove}"
          @touchend="${this._handleTouchEnd}"
          @pointerdown="${this._handlePointerDown}"
          @pointermove="${this._handlePointerMove}"
          @pointerup="${this._handlePointerUp}"
          @scroll="${t ? p : this._handleScroll}"
        >
          <div
            class="grid ${t ? "paginated" : ""} ${m ? "auto-columns" : ""} ${g ? "horizontal" : ""}"
            style="--jf-columns: ${_}; --jf-grid-rows: ${_}"
          >
            ${this._useRouletteTile() && (!t || this._currentPage === 0) ? this._renderRouletteTile() : p}
            ${u.map((b) => l`
                <jellyha-media-item
                    .hass=${this.hass}
                    .config=${this._config}
                    .item=${b}
                    .layout=${"grid"}
                    .isNextUpHighlight=${this._config.media_type === "next_up" && b.id === this._mostRecentNextUpItemId}
                    @jellyha-action=${this._handleItemAction}
                ></jellyha-media-item>
            `)}
          </div>
        </div>
        ${t && c > 1 ? this._renderPagination(c) : p}
        ${t ? p : this._renderScrollIndicator()}
      </div>
    `;
  }
  /**
   * Render featured layout: first item of each page as a large hero poster,
   * and the remaining items (default 3) as a compact, height-locked queue beside it.
   */
  _renderFeatured(e, t) {
    const i = this._getEffectiveItemsPerPage(), a = this._config.max_pages, s = a ? Number(a) : 0, o = s > 0 ? s : 1 / 0, r = Math.min(Math.ceil(e.length / i), o), n = this._currentPage * i, c = e.slice(n, n + i), [h, ...u] = c;
    if (!h) return l``;
    const _ = Math.max(1, this._config.columns || 1), m = Math.max(2, Math.min(3, this._config.rows || 3)), g = _ >= 3 || this._isFeaturedCramped;
    return l`
      <div 
        class="featured-wrapper"
        @touchstart="${this._handleTouchStart}"
        @touchmove="${this._handleTouchMove}"
        @touchend="${this._handleTouchEnd}"
        @pointerdown="${this._handlePointerDown}"
        @pointermove="${this._handlePointerMove}"
        @pointerup="${this._handlePointerUp}"
      >
        <div class="featured ${u.length === 0 ? "single" : ""} ${_ > 1 ? "multi-column" : ""} rows-${m}">
            <div class="featured-hero-container">
              <jellyha-media-item
                class="featured-main"
                .hass=${this.hass}
                .config=${this._config}
                .item=${h}
                .layout=${"featured-hero"}
                .isNextUpHighlight=${this._config.media_type === "next_up" && h.id === this._mostRecentNextUpItemId}
                @jellyha-action=${this._handleItemAction}
              ></jellyha-media-item>
            </div>
            ${u.length > 0 ? l`
              <div 
                class="featured-side columns-${_} rows-${m} ${g ? "cramped" : ""}"
                style="--jf-featured-columns: ${_}; --jf-featured-rows: ${m};"
              >
                ${u.map((b) => l`
                  <jellyha-media-item
                    class="${g ? "cramped" : ""}"
                    .hass=${this.hass}
                    .config=${this._config}
                    .item=${b}
                    .layout=${"featured-queue"}
                    .isCramped=${g}
                    .isNextUpHighlight=${this._config.media_type === "next_up" && b.id === this._mostRecentNextUpItemId}
                    @jellyha-action=${this._handleItemAction}
                  ></jellyha-media-item>
                `)}
              </div>
            ` : p}
          </div>
        ${t && r > 1 ? this._renderPagination(r) : p}
      </div>
    `;
  }
  /**
   * Main Pagination Render Dispatcher
   * Decides between standard and smart pagination based on page count
   */
  _renderPagination(e) {
    return this._config.show_pagination_dots === !1 ? l`` : e <= 5 ? this._renderStandardPagination(e) : this._renderSmartPagination(e);
  }
  /**
   * Render Standard Pagination (Existing Logic preserved)
   */
  _renderStandardPagination(e) {
    return l`
      <div class="pagination-dots">
        ${Array.from({ length: e }, (t, i) => l`
          <button
            type="button"
            class="pagination-dot ${i === this._currentPage ? "active" : ""}"
            data-page="${i}"
            @click="${this._onDotClick}"
            aria-label="${i === this._currentPage ? `Page ${i + 1}, current page` : `Go to page ${i + 1}`}"
            aria-current="${i === this._currentPage ? "true" : "false"}"
          ></button>
        `)}
      </div>
    `;
  }
  /**
   * Render Smart Sliding Pagination (iOS Style)
   */
  _renderSmartPagination(e) {
    const n = -(this._currentPage * 16) + 32;
    return l`
      <div class="pagination-container smart" style="width: ${72}px">
        <div 
          class="pagination-track" 
          style="transform: translateX(${n}px); width: ${e * 16}px"
        >
          ${Array.from({ length: e }, (c, h) => {
      const u = Math.abs(h - this._currentPage);
      let _ = "smart-dot";
      return h === this._currentPage ? _ += " active" : u > 2 ? _ += " hidden" : u === 2 && (_ += " small"), l`
              <button
                type="button"
                class="${_}"
                data-page="${h}"
                @click="${this._onDotClick}"
                aria-label="${h === this._currentPage ? `Page ${h + 1} of ${e}, current page` : `Go to page ${h + 1} of ${e}`}"
                aria-current="${h === this._currentPage ? "true" : "false"}"
              ></button>
            `;
    })}
        </div>
      </div>
    `;
  }
  /**
   * Perform configured action
   */
  _performAction(e, t) {
    let i = "none";
    switch (t === "click" ? i = this._config.click_action || "more-info" : t === "hold" ? i = this._config.hold_action || "jellyfin" : t === "double_tap" && (i = this._config.double_tap_action || "none"), i) {
      case "jellyfin":
        this._openExternalUrl(e.jellyfin_url, e);
        break;
      case "play-client":
        this._playOnClient(e, t);
        break;
      case "cast":
        this._castMedia(e, t);
        break;
      case "more-info":
        this._showItemDetails(e);
        break;
      case "trailer":
        e.trailer_url ? he(e.trailer_url, "_blank") : Ne(this, "hass-notification", {
          message: d(this.hass.locale?.language || this.hass.language, "no_trailer")
        });
        break;
      case "call-service":
        this._callCustomService(e, t);
        break;
      case "play-browser":
        this._playInBrowser(e, t);
        break;
    }
  }
  _playInBrowser(e, t = "click") {
    let i = this._config.subtitle_mode, a = this._config.subtitle_language;
    t === "click" ? (this._config.click_subtitle_mode && (i = this._config.click_subtitle_mode), this._config.click_subtitle_language && (a = this._config.click_subtitle_language)) : t === "hold" ? (this._config.hold_subtitle_mode && (i = this._config.hold_subtitle_mode), this._config.hold_subtitle_language && (a = this._config.hold_subtitle_language)) : t === "double_tap" && (this._config.double_tap_subtitle_mode && (i = this._config.double_tap_subtitle_mode), this._config.double_tap_subtitle_language && (a = this._config.double_tap_subtitle_language)), Zt({
      hass: this.hass,
      item: e,
      configEntryId: e.config_entry_id || e.entry_id,
      serverEntityId: this._config.entity,
      subtitleMode: i,
      subtitleLanguage: a
    });
  }
  async _callCustomService(e, t) {
    let i = "", a = {};
    t === "click" ? (i = this._config.click_service || this._config.service || "", a = this._config.click_service_data || this._config.service_data || {}) : t === "hold" ? (i = this._config.hold_service || this._config.service || "", a = this._config.hold_service_data || this._config.service_data || {}) : t === "double_tap" && (i = this._config.double_tap_service || this._config.service || "", a = this._config.double_tap_service_data || this._config.service_data || {});
    const s = {
      ...a,
      item_id: e.id,
      title: e.name,
      name: e.name,
      media_type: e.type,
      series_name: e.series_name || null,
      series_id: e.series_id || null,
      season: e.season != null ? e.season : null,
      episode: e.episode != null ? e.episode : null,
      year: e.year || null,
      genres: e.genres || [],
      rating: e.rating || null,
      poster_url: e.poster_url || null,
      series_poster_url: e.series_poster_url || null,
      backdrop_url: e.backdrop_url || null,
      date_created: e.date_added || null,
      date_added: e.date_added || null,
      description: e.description || null,
      overview: e.description || null,
      official_rating: e.official_rating || null,
      last_played_date: e.last_played_date || null,
      // Music attributes (Audio, MusicAlbum, MusicArtist, etc.)
      artist: e.artist_name || e.album_artist || null,
      artist_name: e.artist_name || null,
      album: e.album || null,
      album_artist: e.album_artist || null,
      jellyfin_url: e.jellyfin_url || null,
      is_played: e.is_played ?? !1,
      is_favorite: e.is_favorite ?? !1,
      runtime_minutes: e.runtime_minutes || null,
      dynamic_range: e.dynamic_range || null,
      video_range: e.video_range || null,
      video_range_type: e.video_range_type || null,
      video_codec: e.video_codec || null,
      dv_profile: e.dv_profile || null,
      path: e.path || null,
      filepath: e.filepath || e.path || null,
      config_entry_id: e.config_entry_id || e.entry_id || null,
      action_type: t
    };
    if (Ne(this, "jellyha_item_clicked", s), !i) {
      console.warn('JellyHA: "call-service" action selected but no action/service configured.'), Ne(this, "hass-notification", {
        message: 'No script configured for "Run Script" action. Please select a script in the card editor.'
      });
      return;
    }
    const o = i.trim().split("."), r = o[0], n = o.slice(1).join(".");
    if (!r || !n) {
      console.error(`JellyHA: Invalid service name "${i}". Expected format: domain.service (e.g. script.my_script)`), Ne(this, "hass-notification", {
        message: `Invalid script/service name: "${i}". Expected format: script.your_script_name`
      });
      return;
    }
    try {
      await this.hass.callService(r, n, s);
    } catch (c) {
      console.error(`JellyHA: Failed to call service ${i}`, c), Ne(this, "hass-notification", {
        message: `Failed to call ${i}: ${c?.message || c}`
      });
    }
  }
  async _castMedia(e, t) {
    const i = this._config.default_cast_device;
    if (!i) {
      console.warn("JellyHA: No default cast device configured");
      return;
    }
    let a = this._config.subtitle_mode || "auto", s = this._config.subtitle_language;
    t === "click" ? (this._config.click_subtitle_mode && (a = this._config.click_subtitle_mode), this._config.click_subtitle_language && (s = this._config.click_subtitle_language)) : t === "hold" ? (this._config.hold_subtitle_mode && (a = this._config.hold_subtitle_mode), this._config.hold_subtitle_language && (s = this._config.hold_subtitle_language)) : t === "double_tap" && (this._config.double_tap_subtitle_mode && (a = this._config.double_tap_subtitle_mode), this._config.double_tap_subtitle_language && (s = this._config.double_tap_subtitle_language));
    try {
      await this.hass.callService("jellyha", "play_on_chromecast", {
        entity_id: i,
        item_id: e.id,
        server_entity_id: this._config.entity,
        ...e.config_entry_id ? { config_entry_id: e.config_entry_id } : {},
        subtitle_mode: a,
        ...s ? { subtitle_language: s } : {}
      });
    } catch (o) {
      console.error("JellyHA: Failed to cast media", o);
    }
  }
  async _playOnClient(e, t) {
    const i = this._config.default_client_device;
    if (!i) {
      console.warn("JellyHA: No default Jellyfin client device configured"), Ne(this, "hass-notification", {
        message: "No Jellyfin client device configured. Please select a client in the card editor."
      });
      return;
    }
    try {
      await this.hass.callService("jellyha", "session_play", {
        entity_id: i,
        item_id: e.id,
        server_entity_id: this._config.entity,
        ...e.config_entry_id ? { config_entry_id: e.config_entry_id } : {}
      });
    } catch (a) {
      console.error("JellyHA: Failed to play on Jellyfin client", a);
    }
  }
  _openExternalUrl(e, t) {
    let i = e;
    if (!i && t?.id) {
      const o = this.hass?.states[this._config?.entity], r = o?.attributes?.config_external_url || o?.attributes?.server_url;
      r && r.trim() !== "" && (i = `${r.replace(/\/$/, "")}/web/index.html#!/details?id=${t.id}`);
    }
    if (!i) return;
    try {
      const o = new URL(i);
      if (o.hostname.includes("youtube.com") || o.hostname.includes("youtu.be") || o.hostname.includes("vimeo.com")) {
        he(i, "_blank");
        return;
      }
    } catch {
    }
    const s = this.hass?.states[this._config?.entity]?.attributes?.config_external_url;
    if (s && s.trim() !== "")
      try {
        const o = new URL(i), r = new URL(s);
        o.protocol = r.protocol, o.host = r.host, o.port = r.port || "";
        const n = r.pathname === "/" ? "" : r.pathname;
        n && !o.pathname.startsWith(n) && (o.pathname = n + o.pathname), he(o.toString(), "_blank");
        return;
      } catch (o) {
        console.warn("JellyHA: Failed to parse URLs to inject external URL override, falling back to original", o);
      }
    he(i, "_blank");
  }
  /**
   * Render empty state
   */
  _renderEmpty() {
    return l`
      <div class="empty">
        <ha-icon icon="mdi:movie-open-outline"></ha-icon>
        <p>${d(this.hass.locale?.language || this.hass.language, "no_media")}</p>
      </div>
    `;
  }
  /**
   * Render error state
   */
  _renderError(e) {
    return l`
      <ha-card>
        <div class="error">
          <ha-icon icon="mdi:alert-circle"></ha-icon>
          <p>${e}</p>
        </div>
      </ha-card>
    `;
  }
  _getEffectivePlayTargets() {
    if (this._config.enable_custom_play_actions)
      return this._config.modal_play_actions || [];
    const e = [];
    if (this._config.default_cast_device && e.push({
      type: "cast",
      name: "Cast to Chromecast",
      device: this._config.default_cast_device,
      icon: "mdi:cast"
    }), this._config.default_client_device) {
      const t = this.hass?.locale?.language || this.hass?.language || "en";
      e.push({
        type: "client",
        name: d(t, "editor.action_play_client") || "Play on Jellyfin Client",
        device: this._config.default_client_device,
        icon: "mdi:television-play"
      });
    }
    if (this._config.enable_browser_player !== !1) {
      const t = this.hass?.locale?.language || this.hass?.language || "en";
      e.push({
        type: "browser",
        name: d(t, "modal.play_in_browser") || "Play in Browser",
        icon: "mdi:monitor"
      });
    }
    if (this._config.modal_service)
      e.push({
        type: "script",
        name: Ae(this.hass, this._config.modal_service),
        service: this._config.modal_service,
        service_data: this._config.modal_service_data,
        icon: "mdi:play"
      });
    else {
      if (this._config.click_action === "call-service" && (this._config.click_service || this._config.service)) {
        const t = this._config.click_service || this._config.service;
        e.push({
          type: "script",
          name: Ae(this.hass, t),
          service: t,
          service_data: this._config.click_service_data || this._config.service_data,
          icon: "mdi:play"
        });
      }
      this._config.hold_action === "call-service" && this._config.hold_service && (e.some((t) => t.type === "script" && t.service === this._config.hold_service) || e.push({
        type: "script",
        name: Ae(this.hass, this._config.hold_service),
        service: this._config.hold_service,
        service_data: this._config.hold_service_data,
        icon: "mdi:play"
      })), this._config.double_tap_action === "call-service" && this._config.double_tap_service && (e.some((t) => t.type === "script" && t.service === this._config.double_tap_service) || e.push({
        type: "script",
        name: Ae(this.hass, this._config.double_tap_service),
        service: this._config.double_tap_service,
        service_data: this._config.double_tap_service_data,
        icon: "mdi:play"
      }));
    }
    return e;
  }
  async _openRoulette() {
    let e = this._items || [];
    if (this._config.tv_content === "episodes" && this.hass && this._config.entity)
      if (this._rouletteItemsCache && this._rouletteItemsCache.lastUpdate === this._lastUpdate)
        e = this._rouletteItemsCache.items;
      else
        try {
          const t = await this.hass.callWS({
            type: "jellyha/get_items",
            entity_id: this._config.entity,
            server_entity_id: this._config.entity
          });
          t?.items?.length && (e = t.items, this._rouletteItemsCache = { lastUpdate: this._lastUpdate, items: t.items });
        } catch {
        }
    Li({
      items: e,
      playTargets: this._getEffectivePlayTargets(),
      lang: this.hass?.locale?.language || this.hass?.language || "en",
      onDetails: (t) => {
        this._modal && this._modal.addEventListener(
          "closed",
          () => Ri(),
          { once: !0 }
        ), this._showItemDetails(t);
      }
    });
  }
  _showItemDetails(e) {
    if (this._modal) {
      let t = this._config.subtitle_mode || "auto", i = this._config.subtitle_language;
      this._config.click_subtitle_mode && (t = this._config.click_subtitle_mode), this._config.click_subtitle_language && (i = this._config.click_subtitle_language), this._modal.showDialog({
        item: e,
        hass: this.hass,
        defaultCastDevice: this._config.default_cast_device,
        defaultClientDevice: this._config.default_client_device,
        serverEntityId: this._config.entity,
        subtitleMode: t,
        subtitleLanguage: i,
        playTargets: this._getEffectivePlayTargets(),
        showEntityName: this._config.show_entity_name ?? this._config.show_modal_entity_name
      });
    }
  }
  _handleSearchInput(e) {
    const t = e.target;
    this._searchQuery = t.value, this._currentPage = 0;
  }
  _handleGenreChange(e) {
    const t = e.target;
    this._searchGenre = t.value, this._currentPage = 0;
  }
  _isRouletteEnabled() {
    return !!(this._config?.show_roulette && this._config.media_type !== "series" && this._config.media_type !== "next_up");
  }
  _useRouletteTile() {
    if (!this._isRouletteEnabled()) return !1;
    const e = this._config.layout || "carousel";
    return this._config.roulette_style === "tile" && (e === "carousel" || e === "grid");
  }
  _getRouletteButtonPlacement() {
    return !this._isRouletteEnabled() || this._useRouletteTile() ? "none" : this._config.title ? "header" : this._config.show_search ? "search" : "floating";
  }
  _renderRouletteTriggerButton(e = !1) {
    const t = this.hass?.locale?.language || this.hass?.language || "en", i = d(t, "roulette.title") || "Movie Roulette";
    return l`
      <button
        class="roulette-trigger-btn ${e ? "search-inline" : ""}"
        @click=${() => this._openRoulette()}
        title="${i}"
        aria-label="${i}"
      >
        <ha-icon icon="mdi:dice-multiple"></ha-icon>
        ${e ? p : l`<span>${d(t, "roulette.button") || "Roulette"}</span>`}
      </button>
    `;
  }
  _renderRouletteFloatingButton() {
    const e = this.hass?.locale?.language || this.hass?.language || "en", t = d(e, "roulette.title") || "Movie Roulette";
    return l`
      <button
        class="roulette-floating-btn"
        @click=${() => this._openRoulette()}
        title="${t}"
        aria-label="${t}"
      >
        <ha-icon icon="mdi:dice-multiple"></ha-icon>
      </button>
    `;
  }
  _renderRouletteTile() {
    const e = this.hass?.locale?.language || this.hass?.language || "en", t = d(e, "roulette.title") || "Movie Roulette", i = d(e, "roulette.ready_title") || "Ready to Roll?";
    return l`
      <div
        class="roulette-poster-tile"
        role="button"
        tabindex="0"
        title="${t}"
        aria-label="${t}"
        @click=${() => this._openRoulette()}
        @keydown=${(a) => {
      (a.key === "Enter" || a.key === " ") && (a.preventDefault(), this._openRoulette());
    }}
      >
        <div class="roulette-tile-poster">
          <span class="roulette-tile-mark">?</span>
        </div>
        ${this._config.show_title !== !1 ? l`
              <div class="roulette-tile-title">${t}</div>
              ${this._config.show_year !== !1 ? l`<div class="roulette-tile-subtitle">${i}</div>` : p}
            ` : p}
      </div>
    `;
  }
  _renderSearchBar(e, t = !1) {
    const i = /* @__PURE__ */ new Set();
    (this._items || []).forEach((o) => {
      o.genres && o.genres.forEach((r) => i.add(r));
    });
    const a = Array.from(i).sort(), s = this.hass.locale?.language || this.hass.language;
    return l`
      <div class="search-container">
        <div class="search-input-wrapper">
          <ha-icon icon="mdi:magnify" class="search-icon"></ha-icon>
          <input 
            type="text" 
            class="search-input" 
            placeholder="${d(s, "search.placeholder_title")}"
            .value="${this._searchQuery}"
            @input="${this._handleSearchInput}"
          />
          ${this._searchQuery ? l`
            <button class="clear-search" @click="${() => {
      this._searchQuery = "", this._currentPage = 0;
    }}">
              <ha-icon icon="mdi:close"></ha-icon>
            </button>
          ` : p}
        </div>
        
        <div class="search-select-wrapper">
          <select class="search-select" @change="${this._handleGenreChange}" .value="${this._searchGenre}">
             <option value="">${d(s, "search.all_genres")}</option>
             ${a.map((o) => l`
               <option value="${o}">${o}</option>
             `)}
          </select>
          <ha-icon icon="mdi:chevron-down" class="select-icon"></ha-icon>
        </div>
        ${t ? this._renderRouletteTriggerButton(!0) : p}
      </div>
    `;
  }
};
R.styles = Ni;
U([
  B({ attribute: !1 })
], R.prototype, "hass", 2);
U([
  f()
], R.prototype, "_config", 2);
U([
  f()
], R.prototype, "_currentPage", 2);
U([
  f()
], R.prototype, "_itemsPerPage", 2);
U([
  f()
], R.prototype, "_pressStartTime", 2);
U([
  f()
], R.prototype, "_holdTimer", 2);
U([
  f()
], R.prototype, "_isHoldActive", 2);
U([
  f()
], R.prototype, "_rewindActive", 2);
U([
  f()
], R.prototype, "_items", 2);
U([
  f()
], R.prototype, "_error", 2);
U([
  f()
], R.prototype, "_lastUpdate", 2);
U([
  f()
], R.prototype, "_mostRecentNextUpItemId", 2);
U([
  f()
], R.prototype, "_searchQuery", 2);
U([
  f()
], R.prototype, "_searchGenre", 2);
U([
  ha("jellyha-item-details-modal")
], R.prototype, "_modal", 2);
U([
  f()
], R.prototype, "_effectiveListColumns", 2);
U([
  f()
], R.prototype, "_isFeaturedCramped", 2);
U([
  f()
], R.prototype, "_scrollProgress", 2);
U([
  f()
], R.prototype, "_hasScrollableContent", 2);
R = U([
  ae("jellyha-library-card")
], R);
var Fa = Object.defineProperty, Ha = Object.getOwnPropertyDescriptor, ei = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Ha(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Fa(t, i, s), s;
};
function qa(e, t, i) {
  const a = new CustomEvent(t, {
    bubbles: !0,
    composed: !0,
    detail: i
  });
  e.dispatchEvent(a);
}
let ct = class extends G {
  constructor() {
    super(...arguments), this._filterLibrarySensors = (e) => {
      const t = e?.entity_id;
      return !t || !t.startsWith("sensor.") ? !1 : t === this._config?.roulette_entity ? !0 : !!e?.attributes?.entry_id && (t.endsWith("_library") || t.endsWith("_movies"));
    }, this._filterCastDevices = (e) => {
      const t = e?.entity_id;
      if (!t || !t.startsWith("media_player.")) return !1;
      if (t === this._config?.default_cast_device) return !0;
      const i = this.hass?.entities?.[t]?.platform;
      return i ? i === "cast" : !t.startsWith("media_player.jellyha_");
    }, this._filterClientDevices = (e) => {
      const t = e?.entity_id;
      if (!t || !t.startsWith("media_player.")) return !1;
      if (t === this._config?.default_client_device) return !0;
      const i = this.hass?.states?.[t] || e;
      if (!i || i.state === "unavailable" || i.state === "unknown") return !1;
      const a = this.hass?.entities?.[t];
      if (a?.disabled_by) return !1;
      const s = a?.unique_id || "";
      return s.includes("_media_browser") || t.includes("library_browser") || t.includes("media_browser") || s.includes("_media_player_") && !s.includes("_device_player_") ? !1 : a?.platform === "jellyha" || t.startsWith("media_player.jellyha_");
    };
  }
  setConfig(e) {
    this._config = e;
  }
  render() {
    if (!this.hass || !this._config)
      return l``;
    const e = (g, b) => {
      const y = String(this.hass.states[g]?.attributes?.friendly_name || g), v = String(this.hass.states[b]?.attributes?.friendly_name || b);
      return y.localeCompare(v);
    }, t = Object.keys(this.hass.states).filter(
      (g) => g.startsWith("media_player.jellyha_") && !g.includes("_library_browser") && !g.endsWith("_browser")
    ).sort(e), i = Object.keys(this.hass.states).filter(
      (g) => g.startsWith("media_player.") && !g.startsWith("media_player.jellyha_") && !g.includes("_library_browser") && !g.endsWith("_browser")
    ).sort(e), a = [
      ...t.map((g) => ({
        entity: g,
        label: `${this.hass.states[g]?.attributes?.friendly_name || g} (JellyHA)`
      })),
      ...i.map((g) => ({
        entity: g,
        label: `${this.hass.states[g]?.attributes?.friendly_name || g} (Media Player)`
      }))
    ];
    this._config.entity && !a.some((g) => g.entity === this._config.entity) && a.unshift({
      entity: this._config.entity,
      label: String(this.hass.states[this._config.entity]?.attributes?.friendly_name || this._config.entity)
    });
    const s = this.hass.locale?.language || this.hass.language, o = d(s, "editor.media_player") || "Media Player", n = [
      this._config.playing_display_mode === "full_art" ? d(s, "editor.playing_display_mode_full_art") || "Full Artwork" : d(s, "editor.playing_display_mode_card") || "Card Layout",
      this._config.show_background !== !1 ? "Backdrop" : "No backdrop",
      this._config.show_media_type_badge !== !1 ? `Badge: ${this._config.badge_style || this._config.media_type_badge_style || "poster"}` : "No badge"
    ].join(" · "), c = [];
    this._config.show_controls !== !1 && c.push("Playback"), this._config.show_skip_segment !== !1 && c.push("Skip Intro"), this._config.show_power_button !== !1 && this._config.show_power !== !1 && c.push("Power"), (this._config.show_volume === !0 || this._config.show_volume !== !1 && this._config.volume_entity) && c.push("Volume");
    const h = c.length > 0 ? c.join(" · ") : "Minimal", u = this._config.idle_backdrop_cycle === !0 ? [
      this._config.idle_content_source || "random",
      this._config.idle_display_mode || "backdrop",
      ...this._config.idle_content_source !== "latest_movie" && this._config.idle_content_source !== "latest_episode" ? [`${this._config.idle_cycle_interval || 20}s`] : []
    ].join(" · ") : d(s, "editor.idle_off") || "Off", _ = [];
    this._config.enable_custom_play_actions ? _.push(`Custom (${this._config.modal_play_actions?.length || 0})`) : (this._config.default_cast_device && _.push("Cast"), this._config.default_client_device && _.push("Client"), this._config.enable_browser_player !== !1 && _.push("Browser"), this._config.modal_service && _.push("Script"));
    const m = this._config.show_roulette === !1 ? d(s, "editor.idle_off") || "Off" : ["Idle", ..._].join(" · ");
    return l`
      <div class="card-config">
        <!-- Essentials (always visible) -->
        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{
      select: {
        mode: "dropdown",
        custom_value: !0,
        options: a.map((g) => ({
          value: g.entity,
          label: g.label
        }))
      }
    }}
            .value=${this._config.entity || ""}
            .label=${o}
            label="${o}"
            @value-changed=${this._entityChanged}
          ></ha-selector>
        </div>

        <div class="form-row">
          <ha-selector
            .hass=${this.hass}
            .selector=${{ text: {} }}
            .value=${this._config.title || ""}
            .label="${d(s, "editor.title")} (Optional)"
            label="${d(s, "editor.title")} (Optional)"
            @value-changed=${this._titleChanged}
          ></ha-selector>
        </div>

        <!-- Section 1: Appearance & Display -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:palette"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(s, "editor.section_appearance") || "Appearance & Display"}</span>
              <span class="panel-summary">${n}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      select: {
        mode: "box",
        options: [
          { value: "card", label: d(s, "editor.playing_display_mode_card") || "Card Layout (Poster + Details)" },
          { value: "full_art", label: d(s, "editor.playing_display_mode_full_art") || "Full Artwork (Cinematic Hero)" }
        ]
      }
    }}
                .value=${this._config.playing_display_mode || "card"}
                .label="${d(s, "editor.playing_display_mode") || "Playback Display Style"}"
                label="${d(s, "editor.playing_display_mode") || "Playback Display Style"}"
                @value-changed=${this._playingDisplayModeChanged}
              ></ha-selector>
            </div>

            ${this._config.playing_display_mode === "full_art" ? l`
              <div class="form-pair" style="margin-top: 8px;">
                <div>
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "backdrop", label: d(s, "editor.playing_artwork_source_backdrop") || "Fanart Backdrop" },
          { value: "poster", label: d(s, "editor.playing_artwork_source_poster") || "Poster" }
        ]
      }
    }}
                    .value=${this._config.playing_artwork_source || "backdrop"}
                    .label="${d(s, "editor.playing_artwork_source") || "Playback Artwork Image"}"
                    label="${d(s, "editor.playing_artwork_source") || "Playback Artwork Image"}"
                    @value-changed=${this._playingArtworkSourceChanged}
                  ></ha-selector>
                </div>
                <div>
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "cover", label: d(s, "editor.playing_artwork_fit_cover") || "Cover (Fill Card)" },
          { value: "contain", label: d(s, "editor.playing_artwork_fit_contain") || "Contain (Fit Whole Image)" }
        ]
      }
    }}
                    .value=${this._config.playing_artwork_fit || "cover"}
                    .label="${d(s, "editor.playing_artwork_fit") || "Artwork Fit"}"
                    label="${d(s, "editor.playing_artwork_fit") || "Artwork Fit"}"
                    @value-changed=${this._playingArtworkFitChanged}
                  ></ha-selector>
                </div>
              </div>
            ` : ""}

            <div class="section-divider"></div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_title !== !1}
                  @change=${this._showTitleChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_title")}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_subtitle !== !1}
                  @change=${this._showSubtitleChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_subtitle")}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_media_type_badge !== !1}
                @change=${this._showMediaTypeBadgeChanged}
              ></ha-switch>
              <span>${d(s, "editor.show_media_type_badge")}</span>
            </div>

            ${this._config.show_media_type_badge !== !1 ? l`
              <div class="form-row" style="margin-left: 16px; margin-top: 4px; margin-bottom: 12px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "poster", label: d(s, "editor.badge_style_poster") },
          { value: "header", label: d(s, "editor.badge_style_header") },
          { value: "inline", label: d(s, "editor.badge_style_inline") },
          { value: "none", label: d(s, "editor.badge_style_none") }
        ]
      }
    }}
                  .value=${this._config.badge_style || this._config.media_type_badge_style || "poster"}
                  .label="${d(s, "editor.badge_style")}"
                  label="${d(s, "editor.badge_style")}"
                  @value-changed=${this._badgeStyleChanged}
                ></ha-selector>
              </div>
            ` : ""}

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      select: {
        multiple: !0,
        reorder: !0,
        mode: "dropdown",
        options: [
          { value: "year", label: d(s, "editor.show_year") || "Release Year" },
          { value: "runtime", label: d(s, "editor.show_runtime") || "Runtime" },
          { value: "rating", label: d(s, "editor.show_rating") || "Rating (★)" },
          { value: "genres", label: d(s, "editor.show_genres") || "Genres" }
        ]
      }
    }}
                .value=${ji(this._config)}
                .label=${"Metadata Row (Ordered — drag or select in order)"}
                label="Metadata Row (Ordered — drag or select in order)"
                @value-changed=${this._metadataItemsChanged}
              ></ha-selector>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_description !== !1}
                @change=${this._showDescriptionChanged}
              ></ha-switch>
              <span>${d(s, "editor.show_description") || "Show Description"}</span>
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      select: {
        multiple: !0,
        reorder: !0,
        mode: "dropdown",
        options: [
          { value: "user", label: d(s, "editor.show_user") || "User Name" },
          { value: "device", label: d(s, "editor.show_device_name") || "Device Name" },
          { value: "client", label: d(s, "editor.show_client") || "Client App" }
        ]
      }
    }}
                .value=${Nt(this._config)}
                .label=${"Session Info Line (Ordered — drag or select in order)"}
                label="Session Info Line (Ordered — drag or select in order)"
                @value-changed=${this._sessionItemsChanged}
              ></ha-selector>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_time === !0}
                  @change=${this._showTimeChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_time")}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_background !== !1}
                  @change=${this._showBackgroundChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_background")}</span>
              </div>
            </div>

            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.use_series_image === !0}
                @change=${this._useSeriesImageChanged}
              ></ha-switch>
              <span>${d(s, "editor.use_series_image")}</span>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 2: Controls, Power & Volume -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:remote"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(s, "editor.section_controls") || "Controls, Power & Volume"}</span>
              <span class="panel-summary">${h}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_controls !== !1}
                @change=${this._showControlsChanged}
              ></ha-switch>
              <span>${d(s, "editor.show_controls") || "Show Playback Controls"}</span>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_skip_segment !== !1}
                  @change=${(g) => this._updateConfig("show_skip_segment", g.target.checked)}
                ></ha-switch>
                <span>${d(s, "editor.show_skip_segment") || "Show Skip Intro Button"}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_transfer_button !== !1}
                  @change=${(g) => this._updateConfig("show_transfer_button", g.target.checked)}
                ></ha-switch>
                <span>${d(s, "editor.show_transfer_button") || "Show Transfer Playback"}</span>
              </div>
            </div>

            <div class="section-divider"></div>
            <div class="subsection-title">
              ${d(s, "editor.power_section_title") || "TV / Display Power"}
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      entity: {
        domain: ["media_player", "switch", "script", "button", "scene", "input_boolean"]
      }
    }}
                .value=${this._config.power_entity || ""}
                .label="${d(s, "editor.power_entity") || "Power Entity (TV, Switch, Script, etc.)"}"
                label="${d(s, "editor.power_entity") || "Power Entity (TV, Switch, Script, etc.)"}"
                .helper="${d(s, "editor.power_entity_helper") || "Optional. If not set, the default selected Media Player will be used."}"
                helper="${d(s, "editor.power_entity_helper") || "Optional. If not set, the default selected Media Player will be used."}"
                .placeholder=${this._defaultEntityPlaceholder}
                placeholder=${this._defaultEntityPlaceholder}
                .required=${!1}
                @value-changed=${this._powerEntityChanged}
              ></ha-selector>
            </div>

            <div class="form-row">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      entity: {}
    }}
                .value=${this._config.power_state_entity || ""}
                .label="${d(s, "editor.power_state_entity") || "Power State Entity (Optional state sensor)"}"
                label="${d(s, "editor.power_state_entity") || "Power State Entity (Optional state sensor)"}"
                .required=${!1}
                @value-changed=${this._powerStateEntityChanged}
              ></ha-selector>
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_power_button !== !1 && this._config.show_power !== !1}
                  @change=${this._showPowerButtonChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_power_button") || "Show Power Button"}</span>
              </div>
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.stop_on_power_off !== !1}
                  @change=${this._stopOnPowerOffChanged}
                ></ha-switch>
                <span>${d(s, "editor.stop_on_power_off") || "Stop Media on Power Off"}</span>
              </div>
            </div>

            <div class="section-divider"></div>
            <div class="subsection-title">
              ${d(s, "editor.volume_section_title") || "Volume Controls"}
            </div>

            <div class="checkbox-pair">
              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_volume === !0 || this._config.show_volume !== !1 && !!this._config.volume_entity}
                  @change=${this._showVolumeChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_volume") || "Show Volume Controls"}</span>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_volume_step_buttons !== !1}
                  @change=${this._showVolumeStepButtonsChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_volume_step_buttons") || "Show Step Buttons (− / +)"}</span>
              </div>
            </div>

            <div class="form-row" style="margin-top: 10px;">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      entity: {
        domain: "media_player"
      }
    }}
                .value=${this._config.volume_entity || ""}
                .label="${d(s, "editor.volume_entity") || "Volume Entity (External AVR/Soundbar, Optional)"}"
                label="${d(s, "editor.volume_entity") || "Volume Entity (External AVR/Soundbar, Optional)"}"
                .helper="${d(s, "editor.volume_entity_helper") || "Optional. If not set, the default selected Media Player will be used."}"
                helper="${d(s, "editor.volume_entity_helper") || "Optional. If not set, the default selected Media Player will be used."}"
                .placeholder=${this._defaultEntityPlaceholder}
                placeholder=${this._defaultEntityPlaceholder}
                .required=${!1}
                @value-changed=${this._volumeEntityChanged}
              ></ha-selector>
            </div>

            <div class="form-row" style="margin-top: 10px;">
              <ha-selector
                .hass=${this.hass}
                .selector=${{
      number: {
        min: 1,
        max: 20,
        step: 1,
        mode: "box"
      }
    }}
                .value=${this._config.volume_step ?? 5}
                .label="${d(s, "editor.volume_step") || "Volume Step %"}"
                label="${d(s, "editor.volume_step") || "Volume Step %"}"
                @value-changed=${this._volumeStepChanged}
              ></ha-selector>
            </div>
          </div>
        </ha-expansion-panel>

        <!-- Section 3: Ambient Showcase (When Idle) -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:image-multiple"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(s, "editor.idle_section_title") || "Ambient Showcase (When Idle)"}</span>
              <span class="panel-summary">${u}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.idle_backdrop_cycle === !0}
                @change=${this._idleBackdropCycleChanged}
              ></ha-switch>
              <span>${d(s, "editor.idle_backdrop_cycle") || "Cycle Library Media when Idle"}</span>
            </div>

            ${this._config.idle_backdrop_cycle === !0 ? l`
              <div class="form-row" style="margin-top: 10px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "random", label: d(s, "editor.idle_source_random") || "Random Library Media" },
          { value: "movies", label: d(s, "editor.media_type_movies") || "Movies Only" },
          { value: "series", label: d(s, "editor.media_type_series") || "TV Shows Only" },
          { value: "recent", label: d(s, "editor.idle_source_recent") || "Recently Added" },
          { value: "latest_movie", label: d(s, "editor.idle_source_latest_movie") || "Latest Movie Added" },
          { value: "latest_episode", label: d(s, "editor.idle_source_latest_episode") || "Latest Episode Added" },
          { value: "latest_both", label: d(s, "editor.idle_source_latest_both") || "Alternating Latest Movie & Episode" }
        ]
      }
    }}
                  .value=${this._config.idle_content_source === "movies" || !this._config.idle_content_source && this._config.idle_media_type === "movies" ? "movies" : this._config.idle_content_source === "series" || !this._config.idle_content_source && this._config.idle_media_type === "series" ? "series" : this._config.idle_content_source || "random"}
                  .label="${d(s, "editor.idle_content_source") || "Content to Showcase"}"
                  label="${d(s, "editor.idle_content_source") || "Content to Showcase"}"
                  @value-changed=${this._idleContentSourceChanged}
                ></ha-selector>
              </div>

              ${this._config.idle_content_source === "recent" ? l`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      number: {
        min: 1,
        max: 50,
        step: 1,
        mode: "box"
      }
    }}
                    .value=${this._config.idle_recent_limit || 15}
                    .label="${d(s, "editor.idle_recent_limit") || "Number of Recent Items"}"
                    label="${d(s, "editor.idle_recent_limit") || "Number of Recent Items"}"
                    @value-changed=${this._idleRecentLimitChanged}
                  ></ha-selector>
                </div>
              ` : ""}

              <div class="form-row" style="margin-top: 10px;">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      select: {
        mode: "box",
        options: [
          { value: "backdrop", label: d(s, "editor.idle_display_mode_backdrop") || "Full Fanart Backdrop (Screensaver)" },
          { value: "card", label: d(s, "editor.idle_display_mode_card") || "Card Layout (Poster + Backdrop)" }
        ]
      }
    }}
                  .value=${this._config.idle_display_mode || "backdrop"}
                  .label="${d(s, "editor.idle_display_mode") || "Display Style"}"
                  label="${d(s, "editor.idle_display_mode") || "Display Style"}"
                  @value-changed=${this._idleDisplayModeChanged}
                ></ha-selector>
              </div>

              ${this._config.idle_content_source === "recent" ? l`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "both", label: d(s, "editor.media_type_both") || "Movies & TV Shows" },
          { value: "movies_episodes", label: d(s, "editor.media_type_movies_episodes") || "Movies & Episodes" },
          { value: "movies", label: d(s, "editor.media_type_movies") || "Movies Only" },
          { value: "series", label: d(s, "editor.media_type_series") || "TV Shows Only" },
          { value: "episodes", label: d(s, "editor.media_type_episodes") || "Episodes Only" }
        ]
      }
    }}
                    .value=${this._config.idle_media_type || "both"}
                    .label="${d(s, "editor.idle_media_type") || "Media Types to Showcase"}"
                    label="${d(s, "editor.idle_media_type") || "Media Types to Showcase"}"
                    @value-changed=${this._idleMediaTypeChanged}
                  ></ha-selector>
                </div>
              ` : ""}

              ${this._config.idle_content_source !== "latest_movie" && this._config.idle_content_source !== "latest_episode" ? l`
                <div class="form-row" style="margin-top: 10px;">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      number: {
        min: 5,
        max: 120,
        step: 5,
        mode: "box"
      }
    }}
                    .value=${this._config.idle_cycle_interval || 20}
                    .label="${d(s, "editor.idle_cycle_interval") || "Cycle Interval (seconds)"}"
                    label="${d(s, "editor.idle_cycle_interval") || "Cycle Interval (seconds)"}"
                    @value-changed=${this._idleCycleIntervalChanged}
                  ></ha-selector>
                </div>
              ` : ""}
            ` : ""}
          </div>
        </ha-expansion-panel>

        <!-- Section 4: Movie Roulette & Details Modal -->
        <ha-expansion-panel outlined>
          <div slot="header" class="panel-header">
            <ha-icon icon="mdi:dice-multiple"></ha-icon>
            <div class="panel-header-text">
              <span class="panel-title">${d(s, "editor.section_roulette") || "Movie Roulette & Details"}</span>
              <span class="panel-summary">${m}</span>
            </div>
          </div>
          <div class="panel-content">
            <div class="checkbox-row">
              <ha-switch
                .checked=${this._config.show_roulette !== !1}
                @change=${this._showRouletteChanged}
              ></ha-switch>
              <span>${d(s, "editor.show_roulette_idle") || "Show Roulette Button (When Idle)"}</span>
            </div>

            ${this._config.show_roulette !== !1 ? l`
              <div class="form-row" style="margin-top: 10px;">
                <ha-entity-picker
                  .hass=${this.hass}
                  .value=${this._config.roulette_entity || ""}
                  .includeDomains=${["sensor"]}
                  .entityFilter=${this._filterLibrarySensors}
                  .label=${d(s, "editor.roulette_library_entity") || "Library Sensor (Optional)"}
                  label="${d(s, "editor.roulette_library_entity") || "Library Sensor (Optional)"}"
                  @value-changed=${this._rouletteEntityChanged}
                ></ha-entity-picker>
                <div class="helper-text">
                  ${d(s, "editor.roulette_library_entity_helper") || "Optional. Automatically detects your JellyHA library if left blank."}
                </div>
              </div>

              <div class="section-divider"></div>
              <div class="subsection-title">
                ${d(s, "editor.more_info_playback_title") || "More Information Playback"}
              </div>

              <div class="form-row">
                <ha-entity-picker
                  .hass=${this.hass}
                  .value=${this._config.default_cast_device || ""}
                  .includeDomains=${["media_player"]}
                  .entityFilter=${this._filterCastDevices}
                  .label=${d(s, "editor.default_cast_device") || "Default Cast Device"}
                  label="${d(s, "editor.default_cast_device") || "Default Cast Device"}"
                  @value-changed=${this._defaultCastDeviceChanged}
                ></ha-entity-picker>
              </div>

              ${this._config.default_cast_device ? l`
                <div class="form-row">
                  <ha-selector
                    .hass=${this.hass}
                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "auto", label: d(s, "editor.subtitles_auto") || "Auto (Jellyfin User Profile)" },
          { value: "none", label: d(s, "editor.subtitles_none") || "None (Disabled)" },
          { value: "forced_only", label: d(s, "editor.subtitles_forced_only") || "Forced Only" },
          { value: "custom", label: d(s, "editor.subtitles_custom") || "Custom Language List" }
        ]
      }
    }}
                    .value=${this._config.subtitle_mode || "auto"}
                    .label=${d(s, "editor.subtitles") || "Cast Subtitles"}
                    label="${d(s, "editor.subtitles") || "Cast Subtitles"}"
                    @value-changed=${this._subtitleModeChanged}
                  ></ha-selector>
                </div>

                ${this._config.subtitle_mode === "custom" ? l`
                  <div class="form-row">
                    <ha-selector
                      .hass=${this.hass}
                      .selector=${{ text: {} }}
                      .value=${this._config.subtitle_language || ""}
                      .label=${d(s, "editor.subtitle_languages") || "Cast Subtitle Priority (e.g. sl, en)"}
                      label="${d(s, "editor.subtitle_languages") || "Cast Subtitle Priority (e.g. sl, en)"}"
                      @value-changed=${this._subtitleLanguageChanged}
                    ></ha-selector>
                  </div>
                ` : ""}
              ` : ""}

              <div class="form-row">
                <ha-entity-picker
                  .hass=${this.hass}
                  .value=${this._config.default_client_device || ""}
                  .includeDomains=${["media_player"]}
                  .entityFilter=${this._filterClientDevices}
                  .label=${d(s, "editor.default_client_device") || "Default Jellyfin Client"}
                  label="${d(s, "editor.default_client_device") || "Default Jellyfin Client"}"
                  @value-changed=${this._defaultClientDeviceChanged}
                ></ha-entity-picker>
              </div>

              <div class="form-row">
                <ha-selector
                  .hass=${this.hass}
                  .selector=${{
      entity: {
        domain: "script"
      }
    }}
                  .value=${this._config.modal_service || ""}
                  .label=${d(s, "editor.service_to_call") || "Play Script / Service"}
                  label="${d(s, "editor.service_to_call") || "Play Script / Service"}"
                  @value-changed=${this._modalServiceChanged}
                ></ha-selector>
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.enable_browser_player !== !1}
                  @change=${this._enableBrowserPlayerChanged}
                ></ha-switch>
                <span>${d(s, "editor.enable_browser_player") || "Enable Browser Player"}</span>
              </div>

              <div class="section-divider"></div>
              <div class="subsection-title">
                ${d(s, "editor.more_info_advanced_title") || "Advanced More Information Options"}
              </div>

              <div class="checkbox-row">
                <ha-switch
                  .checked=${this._config.show_modal_entity_name !== !1 && this._config.show_entity_name !== !1}
                  @change=${this._showModalEntityNameChanged}
                ></ha-switch>
                <span>${d(s, "editor.show_modal_entity_name") || "Show Entity ID in Play Menu"}</span>
              </div>

              <div class="checkbox-row" style="margin-top: 10px; margin-bottom: 4px;">
                <ha-switch
                  .checked=${this._config.enable_custom_play_actions === !0}
                  @change=${this._enableCustomPlayActionsChanged}
                ></ha-switch>
                <span>${d(s, "editor.enable_custom_play_actions") || "Custom Play Actions"}</span>
              </div>
              <div class="helper-text">
                ${d(s, "editor.custom_play_actions_helper") || "When enabled, play targets in the More Info dialog are controlled by modal_play_actions in YAML. You can add multiple scripts, cast devices, or custom labels. When disabled, standard card settings are used."}
                <a
                  href="https://github.com/zupancicmarko/JellyHA/blob/main/docs/cards.md#custom-play-actions-modal_play_actions"
                  target="_blank"
                  rel="noopener noreferrer"
                >${d(s, "editor.view_yaml_examples") || "View YAML examples ↗"}</a>
              </div>
              ${this._config.enable_custom_play_actions && (!this._config.modal_play_actions || this._config.modal_play_actions.length === 0) ? l`
                  <div class="warning-banner">
                    <ha-icon icon="mdi:alert-outline"></ha-icon>
                    <span>${d(s, "editor.custom_play_actions_none_configured") || "None of the actions have been selected yet. Configure a Cast device or Script above, or define custom play targets in YAML under modal_play_actions."}</span>
                  </div>
                ` : ""}
            ` : ""}
          </div>
        </ha-expansion-panel>
      </div>
    `;
  }
  _idleBackdropCycleChanged(e) {
    const t = e.target;
    this._updateConfig("idle_backdrop_cycle", t.checked);
  }
  _idleContentSourceChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && (t === "movies" ? (this._updateConfig("idle_content_source", "movies"), this._updateConfig("idle_media_type", "movies")) : t === "series" ? (this._updateConfig("idle_content_source", "series"), this._updateConfig("idle_media_type", "series")) : t === "random" ? (this._updateConfig("idle_content_source", "random"), this._updateConfig("idle_media_type", "both")) : this._updateConfig("idle_content_source", t));
  }
  _idleRecentLimitChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value, i = t !== void 0 ? Number(t) : NaN;
    isNaN(i) || this._updateConfig("idle_recent_limit", i);
  }
  _idleDisplayModeChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("idle_display_mode", t);
  }
  _playingDisplayModeChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("playing_display_mode", t);
  }
  _playingArtworkSourceChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("playing_artwork_source", t);
  }
  _playingArtworkFitChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("playing_artwork_fit", t);
  }
  _idleMediaTypeChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("idle_media_type", t);
  }
  _idleCycleIntervalChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value, i = t !== void 0 ? Number(t) : NaN;
    isNaN(i) || this._updateConfig("idle_cycle_interval", i);
  }
  _showControlsChanged(e) {
    const t = e.target;
    this._updateConfig("show_controls", t.checked);
  }
  _powerEntityChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("power_entity", t || void 0);
  }
  _powerStateEntityChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("power_state_entity", t || void 0);
  }
  _showPowerButtonChanged(e) {
    const t = e.target;
    this._updateConfig("show_power_button", t.checked);
  }
  _stopOnPowerOffChanged(e) {
    const t = e.target;
    this._updateConfig("stop_on_power_off", t.checked);
  }
  _showVolumeChanged(e) {
    const t = e.target;
    this._updateConfig("show_volume", t.checked);
  }
  _volumeEntityChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("volume_entity", t || void 0);
  }
  _showVolumeStepButtonsChanged(e) {
    const t = e.target;
    this._updateConfig("show_volume_step_buttons", t.checked);
  }
  _volumeStepChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value, i = t !== void 0 ? Number(t) : NaN;
    isNaN(i) || this._updateConfig("volume_step", i);
  }
  _entityChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("entity", t);
  }
  _titleChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("title", t || void 0);
  }
  _metadataItemsChanged(e) {
    const t = Array.isArray(e.detail.value) ? e.detail.value : [], i = {
      ...this._config,
      metadata_items: t,
      show_year: t.includes("year"),
      show_runtime: t.includes("runtime"),
      show_ratings: t.includes("rating"),
      show_genres: t.includes("genres")
    };
    this._config = i, this.dispatchEvent(new CustomEvent("config-changed", {
      detail: { config: i },
      bubbles: !0,
      composed: !0
    }));
  }
  _sessionItemsChanged(e) {
    const t = Array.isArray(e.detail.value) ? e.detail.value : [], i = {
      ...this._config,
      session_items: t,
      show_user: t.includes("user"),
      show_device_name: t.includes("device"),
      show_client: t.includes("client")
    };
    this._config = i, this.dispatchEvent(new CustomEvent("config-changed", {
      detail: { config: i },
      bubbles: !0,
      composed: !0
    }));
  }
  _showTitleChanged(e) {
    const t = e.target;
    this._updateConfig("show_title", t.checked);
  }
  _showSubtitleChanged(e) {
    const t = e.target;
    this._updateConfig("show_subtitle", t.checked);
  }
  _showMediaTypeBadgeChanged(e) {
    const t = e.target;
    this._updateConfig("show_media_type_badge", t.checked);
  }
  _badgeStyleChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("badge_style", t);
  }
  _showYearChanged(e) {
    const t = e.target;
    this._updateConfig("show_year", t.checked);
  }
  _showGenresChanged(e) {
    const t = e.target;
    this._updateConfig("show_genres", t.checked);
  }
  _showRatingsChanged(e) {
    const t = e.target;
    this._updateConfig("show_ratings", t.checked);
  }
  _showRuntimeChanged(e) {
    const t = e.target;
    this._updateConfig("show_runtime", t.checked);
  }
  _showDescriptionChanged(e) {
    const t = e.target;
    this._updateConfig("show_description", t.checked);
  }
  _showUserChanged(e) {
    const t = e.target;
    this._updateConfig("show_user", t.checked);
  }
  _showClientChanged(e) {
    const t = e.target;
    this._updateConfig("show_client", t.checked);
  }
  _showDeviceNameChanged(e) {
    const t = e.target;
    this._updateConfig("show_device_name", t.checked);
  }
  _showTimeChanged(e) {
    const t = e.target;
    this._updateConfig("show_time", t.checked);
  }
  _showBackgroundChanged(e) {
    const t = e.target;
    this._updateConfig("show_background", t.checked);
  }
  _useSeriesImageChanged(e) {
    const t = e.target;
    this._updateConfig("use_series_image", t.checked);
  }
  _showRouletteChanged(e) {
    this._updateConfig("show_roulette", e.target.checked);
  }
  _rouletteEntityChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("roulette_entity", t || void 0);
  }
  _defaultCastDeviceChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("default_cast_device", t || void 0);
  }
  _defaultClientDeviceChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("default_client_device", t || void 0);
  }
  _subtitleModeChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    t !== void 0 && this._updateConfig("subtitle_mode", t);
  }
  _subtitleLanguageChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("subtitle_language", t || void 0);
  }
  _modalServiceChanged(e) {
    const t = e.detail && "value" in e.detail ? e.detail.value : e.target?.value;
    this._updateConfig("modal_service", t || void 0);
  }
  _enableBrowserPlayerChanged(e) {
    this._updateConfig("enable_browser_player", e.target.checked);
  }
  _showModalEntityNameChanged(e) {
    this._updateConfig("show_modal_entity_name", e.target.checked);
  }
  _enableCustomPlayActionsChanged(e) {
    this._updateConfig("enable_custom_play_actions", e.target.checked);
  }
  get _defaultEntityPlaceholder() {
    const e = this._config?.entity;
    return e && !e.startsWith("sensor.") && !e.startsWith("binary_sensor.") ? `Default: ${e}` : "";
  }
  _updateConfig(e, t) {
    if (!this._config)
      return;
    const i = { ...this._config };
    t === void 0 || t === "" ? delete i[e] : i[e] = t, this._config = i, qa(this, "config-changed", { config: i });
  }
};
ct.styles = re`
    .form-row {
      margin-bottom: 16px;
    }
    .form-row ha-textfield,
    .form-row ha-select,
    .form-row ha-entity-picker,
    .form-row ha-selector {
      width: 100%;
    }
    .form-pair {
      display: flex;
      gap: 16px;
      margin-bottom: 16px;
    }
    .form-pair > div {
      flex: 1;
      min-width: 0;
    }
    .form-pair ha-selector,
    .form-pair ha-select,
    .form-pair ha-textfield {
      width: 100%;
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .checkbox-pair {
      display: flex;
      gap: 16px;
      margin-bottom: 8px;
    }
    .checkbox-pair .checkbox-row {
      margin-bottom: 0;
      flex: 1;
    }
    ha-expansion-panel {
      margin-bottom: 12px;
      --expansion-panel-summary-padding: 0 16px;
      --expansion-panel-content-padding: 0;
      border-radius: var(--ha-card-border-radius, 12px);
    }
    .panel-header {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 12px 0;
      min-width: 0;
    }
    .panel-header ha-icon {
      color: var(--secondary-text-color, #888);
      flex-shrink: 0;
    }
    .panel-header-text {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }
    .panel-title {
      font-weight: 500;
      font-size: 0.95rem;
      color: var(--primary-text-color);
      line-height: 1.25;
    }
    .panel-summary {
      font-size: 0.78rem;
      color: var(--secondary-text-color, #888);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      margin-top: 2px;
    }
    .panel-content {
      padding: 12px 16px 16px;
    }
    .section-divider {
      height: 1px;
      background: var(--divider-color, rgba(127, 127, 127, 0.2));
      margin: 14px 0 12px 0;
    }
    .subsection-title {
      font-weight: 500;
      font-size: 0.9rem;
      margin-bottom: 10px;
      color: var(--primary-text-color);
    }
    .helper-text {
      font-size: 0.8rem;
      color: var(--secondary-text-color, #888);
      line-height: 1.4;
      margin-top: 2px;
      margin-bottom: 12px;
    }
    .helper-text a {
      color: var(--primary-color, #03a9f4);
      text-decoration: none;
      font-weight: 500;
    }
    .helper-text a:hover {
      text-decoration: underline;
    }
    .warning-banner {
      display: flex;
      align-items: flex-start;
      gap: 8px;
      padding: 10px 12px;
      margin-top: 8px;
      border-radius: 8px;
      background: rgba(255, 167, 38, 0.12);
      border: 1px solid rgba(255, 167, 38, 0.35);
      color: var(--warning-color, #ffb74d);
      font-size: 0.82rem;
      line-height: 1.4;
    }
    .warning-banner ha-icon {
      flex-shrink: 0;
      --mdc-icon-size: 18px;
      margin-top: 1px;
    }
  `;
ei([
  B({ attribute: !1 })
], ct.prototype, "hass", 2);
ei([
  f()
], ct.prototype, "_config", 2);
ct = ei([
  ae("jellyha-now-playing-editor")
], ct);
var Va = Object.defineProperty, Wa = Object.getOwnPropertyDescriptor, I = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Wa(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Va(t, i, s), s;
};
typeof window < "u" && (window.customCards = window.customCards || [], window.customCards.some((e) => e.type === "jellyha-now-playing-card") || window.customCards.push({
  type: "jellyha-now-playing-card",
  name: "JellyHA Now Playing",
  description: "Display currently playing media from Jellyfin",
  preview: !0
}));
let j = class extends G {
  constructor() {
    super(...arguments), this._rewindActive = !1, this._overflowState = 0, this._dominantColor = "var(--primary-color)", this._longPressProgress = 0, this._stopPulse = !1, this._isDragging = !1, this._dragPercentage = 0, this._optimisticSeekPercent = null, this._optimisticPaused = null, this._isSeeking = !1, this._powerActivating = !1, this._skippingSegment = !1, this._transferMenuOpen = !1, this._transferringTarget = null, this._transferError = null, this._selectingAudioMode = null, this._isVolumeDragging = !1, this._dragVolumePercent = null, this._optimisticVolume = {}, this._idleItems = [], this._currentIdleIndex = 0, this._prevIdleIndex = null, this._rouletteItemsCache = null, this._detailsModal = null, this._idleFadeOut = !1, this._lastHapticVolumeTick = 0, this._fetchingIdleItems = !1, this._optimisticPausedPosition = null, this._optimisticVolumeTimers = {}, this._optimisticBaseVolume = {}, this._longPressRaf = null, this._longPressConsumed = !1, this._layoutCheckRaf = null, this._optimisticFavorites = {}, this._resolvedImages = {}, this._fetchingImageKey = null, this._resolvedMetadata = {}, this._fetchingMetadataId = null, this._phrases = [];
  }
  setConfig(e) {
    const t = e.show_power_button ?? e.show_power ?? !0, i = e.show_volume ?? !!e.volume_entity;
    this._config = {
      show_title: !0,
      show_subtitle: !0,
      show_media_type_badge: !0,
      badge_style: "poster",
      show_year: !0,
      show_client: !0,
      show_device_name: !1,
      show_user: !0,
      show_time: !1,
      show_background: !0,
      show_genres: !0,
      show_ratings: !0,
      show_runtime: !0,
      use_series_image: !1,
      show_controls: !0,
      idle_backdrop_cycle: !1,
      idle_cycle_interval: 20,
      idle_display_mode: "backdrop",
      idle_media_type: "both",
      stop_on_power_off: !0,
      show_volume_step_buttons: !0,
      volume_step: 5,
      show_skip_segment: !0,
      show_transfer_button: !0,
      ...e,
      show_power_button: t,
      show_volume: i
    };
  }
  static getConfigElement() {
    return document.createElement("jellyha-now-playing-editor");
  }
  static getStubConfig(e) {
    return {
      entity: Object.keys(e.states).find((a) => a.startsWith("media_player.jellyha_") && !a.includes("_library_browser") && !a.endsWith("_browser")) || "",
      show_title: !0,
      show_subtitle: !0,
      show_media_type_badge: !0,
      badge_style: "poster",
      show_year: !0,
      show_client: !0,
      show_device_name: !1,
      show_user: !0,
      show_time: !1,
      show_background: !0,
      show_genres: !0,
      show_ratings: !0,
      show_runtime: !0,
      use_series_image: !1,
      show_controls: !0,
      idle_backdrop_cycle: !1,
      idle_cycle_interval: 20,
      idle_display_mode: "backdrop",
      idle_media_type: "both"
    };
  }
  getCardSize() {
    return 3;
  }
  getLayoutOptions() {
    return {
      grid_rows: 3,
      grid_columns: 12
    };
  }
  getGridOptions() {
    return {
      columns: 12,
      rows: 3,
      min_columns: 6,
      min_rows: 2
    };
  }
  render() {
    if (!this.hass || !this._config)
      return l``;
    const e = this._config.entity;
    if (!e)
      return this._renderError("Please configure a JellyHA Now Playing entity");
    const t = this.hass.states[e];
    if (!t)
      return this._renderError(d(this.hass.locale?.language || this.hass.language, "entity_not_found") || "Entity not found");
    const i = e.startsWith("media_player."), a = t.attributes, s = i && (t.state === "playing" || t.state === "paused" || t.state === "buffering") || !!a.item_id;
    if (s && (this._lastActiveStateObj = t), !(s || this._isSeeking && !!this._lastActiveStateObj))
      return this._config.idle_backdrop_cycle ? this._renderIdleShowcase() : (this._stopIdleTimer(), this._renderEmpty());
    this._stopIdleTimer();
    const r = !s && this._isSeeking && this._lastActiveStateObj ? this._lastActiveStateObj : t, n = r.attributes, c = this._extractItemId(r), h = c ? null : this._extractHlsToken(r), u = c || h;
    u && !this._resolvedMetadata[u] && (!n.community_rating || !n.year || !n.genres || !n.media_type || !r.attributes.entity_picture) && (c ? this._fetchMissingMetadata(c) : h && this._fetchMissingMetadataByHlsToken(h));
    const _ = u ? this._resolvedMetadata[u] : null, m = this._getDurationSeconds(r), g = this._getCurrentPositionSeconds(r);
    let b = 0;
    this._optimisticSeekPercent !== null ? b = this._optimisticSeekPercent : m > 0 ? b = Math.min(100, Math.max(0, g / m * 100)) : typeof n.progress_percent == "number" && (b = n.progress_percent);
    const y = this._isDragging && m > 0 ? this._dragPercentage / 100 * m : this._optimisticSeekPercent !== null && m > 0 ? this._optimisticSeekPercent / 100 * m : g, v = this._isDragging ? this._dragPercentage : b, w = this._isDragging ? 8 : 6, x = `calc(${v}% + (50 - ${v}) * ${w * 2 / 100}px)`, { seriesImageUrl: k, episodeImageUrl: P } = this._resolveImages(r, _), $ = this._config.use_series_image && k ? k : P || n.image_url || r.attributes.entity_picture || _?.poster_url, T = $, C = c || n.item_id || r.attributes.media_content_id, O = n.backdrop_url || _?.backdrop_url || $, X = O ? F(O, 640) : void 0, Z = `${C}_${this._config.use_series_image ? "series" : "item"}`;
    (Z !== this._cachedItemId || X && X !== this._cachedBackdropUrl) && (this._cachedItemId = Z, this._cachedBackdropUrl = X);
    const J = `${Z}_${T || ""}`;
    J !== this._cachedColorItemId && T && (this._cachedColorItemId = J, this._extractDominantColor(F(T, 80)));
    const M = this._cachedBackdropUrl, S = this._config.show_background !== !1 && M, L = i ? r.state === "paused" : !!n.is_paused, A = this._optimisticPaused !== null ? this._optimisticPaused : L, E = (n.media_type || (_?.type ? _.type : null) || r.attributes.media_content_type || "").toLowerCase(), z = E === "audio" || E === "music";
    let H = n.title || r.attributes.media_title || _?.name || "";
    const q = this._config.show_subtitle !== !1, ue = n.series_title || r.attributes.media_series_title || _?.series_name || "", Me = q && (n.artist_name || r.attributes.media_artist || ue || _?.artist_name) || "", We = n.year ?? _?.year, _e = this._config.show_year !== !1 && We ? String(We) : "", _t = n.season !== void 0 && n.season !== null ? n.season : r.attributes.media_season !== void 0 && r.attributes.media_season !== null ? r.attributes.media_season : _?.season, ke = n.episode !== void 0 && n.episode !== null ? n.episode : r.attributes.media_episode !== void 0 && r.attributes.media_episode !== null ? r.attributes.media_episode : _?.episode, Je = Number(_t), ze = Number(ke), gt = _t != null && ke != null && !isNaN(Je) && !isNaN(ze) && Je >= 0 && ze >= 0, ge = (E === "episode" || E === "tvshow") && gt ? `S${String(Je).padStart(2, "0")}E${String(ze).padStart(2, "0")}` : E === "movie" ? "MOVIE" : E === "episode" ? "EPISODE" : E === "tvshow" ? "SERIES" : n.media_type || _?.type || "", Q = this._config.badge_style || this._config.media_type_badge_style || "poster", $e = this._config.show_media_type_badge !== !1 && !!ge, ce = Q === "inline", Ge = $e && ce && !!ge;
    let mt = !1, Ye = !1;
    $e && Q !== "none" && (Q === "poster" ? mt = !0 : Q === "header" && (Ye = !0));
    const ft = n.runtime_minutes || (m > 0 ? Math.round(m / 60) : _?.runtime_minutes || 0), bt = E === "audio" && m > 0 ? `${Math.floor(m / 60)}m ${Math.floor(m % 60)}s` : ft > 0 ? xe(ft) : "", De = this._config.show_runtime !== !1 && bt ? bt : "", Ke = n.community_rating ?? _?.community_rating ?? _?.rating, Le = Number(Ke), Xe = !isNaN(Le) && Le > 0 ? Le.toFixed(1) : Ke ? String(Ke) : "", me = this._config.show_ratings !== !1 && Xe ? Xe : "", Ze = n.genres && n.genres.length > 0 ? n.genres : _?.genres || [], Qe = this._config.show_genres !== !1 && Ze?.length ? Ze.slice(0, 3) : [];
    ce ? Ge || _e || De || me || Qe.length > 0 : _e || Qe.length > 0;
    const Se = n.user_name || this.hass?.user?.name || "", Ce = n.client || r.attributes.app_name || r.attributes.friendly_name || "", ne = n.device_name || "", pe = Nt(this._config), et = pe.includes("user") ? Se : "", Re = pe.includes("client") ? Ce : "", tt = pe.includes("device") ? ne : "", yt = [...new Set([tt, Re].filter(Boolean))].join(" · "), vt = C && this._optimisticFavorites[C] !== void 0 ? this._optimisticFavorites[C] : n.is_favorite || _?.is_favorite || !1, zt = 125.66, si = zt * (1 - this._longPressProgress), oe = this._supportsRemote(r);
    return this._config.playing_display_mode === "full_art" ? this._renderFullArtPlayingMode({
      stateObj: r,
      rawStateObj: t,
      attributes: n,
      cachedItem: _,
      imageUrl: T,
      backdropUrl: M,
      displayTitle: H,
      subtitle: Me,
      mediaType: E,
      badgeText: ge,
      showBadge: $e,
      badgeStyle: Q,
      showInlineBadge: Ge,
      showHeaderBadge: Ye,
      yearStr: _e,
      runtimeStr: De,
      ratingStr: me,
      genres: Qe,
      userName: et,
      sourceInfo: yt,
      isFavorite: vt,
      supportsRemote: oe,
      isPaused: A,
      isMusic: z,
      durationSeconds: m,
      displayPositionSeconds: y,
      curProgress: v,
      handleLeft: x,
      ringCircumference: zt,
      ringOffset: si
    }) : l`
            <ha-card class="jellyha-now-playing ${S ? "has-background" : ""} ${this._config.title ? "has-title" : ""}" style="--card-dominant-color: ${this._dominantColor};">
                ${S ? l`
                    <div class="card-background" style="background-image: url('${M}')"></div>
                    <div class="card-overlay"></div>
                ` : p}
                
                <div class="card-content">
                    ${this._config.title ? l`
                        <div class="card-header">${this._config.title}</div>
                    ` : p}
                    
                    <div class="main-container">
                        ${T ? l`
                            <div class="poster-container ${oe ? "" : "no-rewind"}" @click=${oe ? this._handlePosterRewind : void 0}>
                                <img src="${F(T, 160)}" alt="${H}" loading="eager" fetchpriority="high" />
                                
                                ${mt ? l`
                                    <span class="poster-badge media-type-badge ${E}">${ge}</span>
                                ` : p}
                                ${!ce && me ? l`
                                    <span class="poster-badge rating-badge rating-pill">
                                        <ha-icon icon="mdi:star"></ha-icon>
                                        <span>${me}</span>
                                    </span>
                                ` : p}
                                ${!ce && De ? l`
                                    <span class="poster-badge runtime-badge genre-pill">
                                        <span>${De}</span>
                                    </span>
                                ` : p}

                                ${this._rewindActive ? l`
                                    <div class="rewind-overlay">
                                        <span>${d(this.hass.locale?.language || this.hass.language, "rewinding")}</span>
                                    </div>
                                ` : p}
                            </div>
                        ` : p}
                        
                        <div class="info-container">
                            <div class="title-row">
                                ${this._config.show_title !== !1 ? l`<div class="title">${H}</div>` : p}
                                <div class="header-actions">
                                    ${Ye ? l`
                                        <span class="media-type-badge header-badge ${E}">${ge}</span>
                                    ` : p}
                                    ${this._renderAudioTrackSelector(r)}
                                    ${this._renderTransferButton(r)}
                                    ${this._renderPowerButton()}
                                </div>
                            </div>

                            <div class="info-top info-middle">
                                ${this._overflowState < 4 && Me ? l`<div class="subtitle">${Me}</div>` : p}
                                ${this._overflowState < 3 ? this._renderMetaRow({
      badge: Ge ? l`<span class="media-type-badge inline-badge ${E}">${ge}</span>` : p,
      year: _e,
      runtime: ce ? De : void 0,
      rating: ce ? me : void 0,
      genres: this._overflowState < 2 ? Qe : [],
      isInline: ce
    }) : p}
                                ${this._overflowState < 1 ? this._renderSessionLine(Se, ne, Ce) : p}
                            </div>

                            <div class="info-bottom">
                                ${oe && this._config.show_controls !== !1 ? l`
                                    <div class="playback-controls">
                                        ${z ? l`
                                            <ha-icon-button class="music-subtle-btn ${vt ? "active" : ""}" .label=${"Favorite"} @click=${() => this._handleFavoriteToggle(n.item_id, vt)}>
                                                <ha-icon icon="${vt ? "mdi:heart" : "mdi:heart-outline"}"></ha-icon>
                                            </ha-icon-button>
                                            <ha-icon-button .label=${d(this.hass.locale?.language || this.hass.language, "previous") || "Previous"} @click=${() => this._handleControl("PreviousTrack")}>
                                                <ha-icon icon="mdi:skip-previous"></ha-icon>
                                            </ha-icon-button>
                                        ` : l`
                                            <ha-icon-button class="seek-btn" .label=${"Rewind 10s"} @click=${() => this._handleSeekRelative(-10)}>
                                                <ha-icon icon="mdi:rewind-10"></ha-icon>
                                            </ha-icon-button>
                                        `}

                                        <div class="play-pause-wrapper ${this._stopPulse ? "stop-pulse" : ""}"
                                            @pointerdown=${this._startLongPress}
                                            @pointerup=${this._endLongPress}
                                            @pointerleave=${this._endLongPress}
                                            @contextmenu=${(Fi) => Fi.preventDefault()}
                                        >
                                            ${this._rewindActive || this._isSeeking || t.state === "buffering" ? l`
                                                <ha-icon-button class="play-pause-btn spinning" .label=${d(this.hass.locale?.language || this.hass.language, "loading")}>
                                                    <ha-icon icon="mdi:loading"></ha-icon>
                                                </ha-icon-button>
                                            ` : A ? l`
                                                <ha-icon-button class="play-pause-btn" .label=${d(this.hass.locale?.language || this.hass.language, "play")} @click=${() => {
      if (this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handleControl(z ? "PlayPause" : "Unpause");
    }}>
                                                    <ha-icon icon="mdi:play"></ha-icon>
                                                </ha-icon-button>
                                            ` : l`
                                                <ha-icon-button class="play-pause-btn" .label=${d(this.hass.locale?.language || this.hass.language, "pause")} @click=${() => {
      if (this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handleControl("Pause");
    }}>
                                                    <ha-icon icon="mdi:pause"></ha-icon>
                                                </ha-icon-button>
                                            `}
                                            ${this._longPressProgress > 0 ? l`
                                                <svg class="stop-ring" viewBox="0 0 44 44">
                                                    <circle cx="22" cy="22" r="20"
                                                        stroke="#ef4444" stroke-width="3" fill="none"
                                                        stroke-dasharray="${zt}"
                                                        stroke-dashoffset="${si}"
                                                        stroke-linecap="round"
                                                        transform="rotate(-90 22 22)" />
                                                </svg>
                                            ` : p}
                                        </div>

                                        ${z ? l`
                                            <ha-icon-button .label=${d(this.hass.locale?.language || this.hass.language, "next") || "Next"} @click=${() => this._handleControl("NextTrack")}>
                                                <ha-icon icon="mdi:skip-next"></ha-icon>
                                            </ha-icon-button>
                                            <ha-icon-button class="music-subtle-btn ${n.repeat_mode && n.repeat_mode !== "RepeatNone" ? "active" : ""}" .label=${"Repeat"} @click=${() => this._handleRepeatMode(n.session_id, n.repeat_mode || "RepeatNone")}>
                                                <ha-icon icon="${n.repeat_mode === "RepeatOne" ? "mdi:repeat-once" : "mdi:repeat"}"></ha-icon>
                                            </ha-icon-button>
                                        ` : l`
                                            <ha-icon-button class="seek-btn" .label=${"Forward 30s"} @click=${() => this._handleSeekRelative(30)}>
                                                <ha-icon icon="mdi:fast-forward-30"></ha-icon>
                                            </ha-icon-button>
                                        `}
                                        ${this._renderSkipSegmentPill(r, _, g, oe)}
                                    </div>
                                ` : l`
                                    ${this._renderSkipSegmentPill(r, _, g, oe, !0)}
                                `}

                                ${this._renderVolumeControls()}

                                <div class="progress-container ${oe ? "" : "readonly"}"
                                    @pointerdown=${oe ? this._startDrag : void 0}
                                    @pointermove=${oe ? this._handleDrag : void 0}
                                    @pointerup=${oe ? this._endDrag : void 0}
                                    @pointercancel=${oe ? this._cancelDrag : void 0}
                                >
                                    <div class="progress-bar">
                                        <div class="progress-fill" style="width: ${v}%; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? "none" : "width 1s linear"}; background: ${this._dominantColor}"></div>
                                        <div class="seek-handle" style="left: ${x}; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? "none" : "left 1s linear"}; transform: translate(-50%, -50%) ${this._isDragging ? "scale(1.3)" : "scale(1)"}; background: ${this._dominantColor}"></div>
                                    </div>
                                </div>

                                ${this._config.show_time && m > 0 ? l`
                                    <div class="timestamps">
                                        <span class="time-elapsed">${this._formatSeconds(y)}</span>
                                        <span class="time-remaining">${this._formatSeconds(-(m - y))}</span>
                                    </div>
                                ` : p}
                            </div>
                        </div>
                    </div>
                </div>
                ${this._renderTransferPopover(r)}
            </ha-card>
        `;
  }
  _renderFullArtPlayingMode(e) {
    const t = this._config.playing_artwork_source === "poster", a = this._config.playing_artwork_fit === "contain" ? "fit-contain" : "fit-cover";
    let s, o = "backdrop-source";
    t ? (s = e.imageUrl || e.backdropUrl, o = "poster-source") : (s = e.backdropUrl || e.imageUrl, o = "backdrop-source");
    const r = s ? F(s, t ? 640 : 960) : "";
    return l`
            <ha-card class="jellyha-now-playing has-background full-art-playing-card ${a} ${this._config.title ? "has-title" : ""}" style="--card-dominant-color: ${this._dominantColor};">
                <div class="full-art-backdrop-container">
                    ${r ? l`
                        <img class="full-art-hero-img ${o} ${a}" src="${r}" alt="${e.displayTitle}" />
                    ` : p}
                    <div class="full-art-scrim"></div>
                </div>

                <div class="full-art-top-overlay">
                    ${this._config.title ? l`
                        <div class="card-header">${this._config.title}</div>
                    ` : p}

                    <div class="full-art-header-row">
                        <div class="title-row">
                            ${this._config.show_title !== !1 ? l`<div class="title">${e.displayTitle}</div>` : l`<div></div>`}
                            ${e.showBadge && e.badgeStyle === "poster" ? l`
                                <span class="media-type-badge header-badge ${e.mediaType}">${e.badgeText}</span>
                            ` : p}
                        </div>
                        <div class="header-actions">
                            ${e.showHeaderBadge ? l`
                                <span class="media-type-badge header-badge ${e.mediaType}">${e.badgeText}</span>
                            ` : p}
                            ${this._renderAudioTrackSelector(e.stateObj)}
                            ${this._renderTransferButton(e.stateObj)}
                            ${this._renderPowerButton()}
                        </div>
                    </div>

                    ${e.subtitle ? l`<div class="subtitle">${e.subtitle}</div>` : p}

                    ${this._renderMetaRow({
      badge: e.showInlineBadge ? l`<span class="media-type-badge inline-badge ${e.mediaType}">${e.badgeText}</span>` : p,
      year: e.yearStr,
      runtime: e.runtimeStr,
      rating: e.ratingStr,
      genres: e.genres,
      isInline: !0
    })}

                    ${this._renderSessionLine(
      e.attributes.user_name || this.hass?.user?.name || "",
      e.attributes.device_name || "",
      e.attributes.client || e.stateObj.attributes.app_name || e.stateObj.attributes.friendly_name || ""
    )}

                    ${this._config.show_description !== !1 && (e.attributes.overview || e.cachedItem?.description) ? l`
                        <div class="full-art-overview">${e.attributes.overview || e.cachedItem?.description}</div>
                    ` : p}
                </div>

                <div class="full-art-bottom-overlay">

                    ${e.supportsRemote && this._config.show_controls !== !1 ? l`
                        <div class="playback-controls">
                            ${e.isMusic ? l`
                                <ha-icon-button class="music-subtle-btn ${e.isFavorite ? "active" : ""}" .label=${"Favorite"} @click=${() => this._handleFavoriteToggle(e.attributes.item_id, e.isFavorite)}>
                                    <ha-icon icon="${e.isFavorite ? "mdi:heart" : "mdi:heart-outline"}"></ha-icon>
                                </ha-icon-button>
                                <ha-icon-button .label=${d(this.hass.locale?.language || this.hass.language, "previous") || "Previous"} @click=${() => this._handleControl("PreviousTrack")}>
                                    <ha-icon icon="mdi:skip-previous"></ha-icon>
                                </ha-icon-button>
                            ` : l`
                                <ha-icon-button class="seek-btn" .label=${"Rewind 10s"} @click=${() => this._handleSeekRelative(-10)}>
                                    <ha-icon icon="mdi:rewind-10"></ha-icon>
                                </ha-icon-button>
                            `}

                            <div class="play-pause-wrapper ${this._stopPulse ? "stop-pulse" : ""}"
                                @pointerdown=${this._startLongPress}
                                @pointerup=${this._endLongPress}
                                @pointerleave=${this._endLongPress}
                                @contextmenu=${(n) => n.preventDefault()}
                            >
                                ${this._rewindActive || this._isSeeking || e.rawStateObj.state === "buffering" ? l`
                                    <ha-icon-button class="play-pause-btn spinning" .label=${d(this.hass.locale?.language || this.hass.language, "loading")}>
                                        <ha-icon icon="mdi:loading"></ha-icon>
                                    </ha-icon-button>
                                ` : e.isPaused ? l`
                                    <ha-icon-button class="play-pause-btn" .label=${d(this.hass.locale?.language || this.hass.language, "play")} @click=${() => {
      if (this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handleControl(e.isMusic ? "PlayPause" : "Unpause");
    }}>
                                        <ha-icon icon="mdi:play"></ha-icon>
                                    </ha-icon-button>
                                ` : l`
                                    <ha-icon-button class="play-pause-btn" .label=${d(this.hass.locale?.language || this.hass.language, "pause")} @click=${() => {
      if (this._longPressConsumed) {
        this._longPressConsumed = !1;
        return;
      }
      this._handleControl("Pause");
    }}>
                                        <ha-icon icon="mdi:pause"></ha-icon>
                                    </ha-icon-button>
                                `}
                                ${this._longPressProgress > 0 ? l`
                                    <svg class="stop-ring" viewBox="0 0 44 44">
                                        <circle cx="22" cy="22" r="20"
                                            stroke="#ef4444" stroke-width="3" fill="none"
                                            stroke-dasharray="${e.ringCircumference}"
                                            stroke-dashoffset="${e.ringOffset}"
                                            stroke-linecap="round"
                                            transform="rotate(-90 22 22)" />
                                    </svg>
                                ` : p}
                            </div>

                            ${e.isMusic ? l`
                                <ha-icon-button .label=${d(this.hass.locale?.language || this.hass.language, "next") || "Next"} @click=${() => this._handleControl("NextTrack")}>
                                    <ha-icon icon="mdi:skip-next"></ha-icon>
                                </ha-icon-button>
                                <ha-icon-button class="music-subtle-btn ${e.attributes.repeat_mode && e.attributes.repeat_mode !== "RepeatNone" ? "active" : ""}" .label=${"Repeat"} @click=${() => this._handleRepeatMode(e.attributes.session_id, e.attributes.repeat_mode || "RepeatNone")}>
                                    <ha-icon icon="${e.attributes.repeat_mode === "RepeatOne" ? "mdi:repeat-once" : "mdi:repeat"}"></ha-icon>
                                </ha-icon-button>
                            ` : l`
                                <ha-icon-button class="seek-btn" .label=${"Forward 30s"} @click=${() => this._handleSeekRelative(30)}>
                                    <ha-icon icon="mdi:fast-forward-30"></ha-icon>
                                </ha-icon-button>
                            `}
                            ${this._renderSkipSegmentPill(e.stateObj, e.cachedItem, e.displayPositionSeconds, e.supportsRemote)}
                        </div>
                    ` : l`
                        ${this._renderSkipSegmentPill(e.stateObj, e.cachedItem, e.displayPositionSeconds, e.supportsRemote, !0)}
                    `}

                    ${this._renderVolumeControls()}

                    <div class="progress-container ${e.supportsRemote ? "" : "readonly"}"
                        @pointerdown=${e.supportsRemote ? this._startDrag : void 0}
                        @pointermove=${e.supportsRemote ? this._handleDrag : void 0}
                        @pointerup=${e.supportsRemote ? this._endDrag : void 0}
                        @pointercancel=${e.supportsRemote ? this._cancelDrag : void 0}
                    >
                        <div class="progress-bar">
                            <div class="progress-fill" style="width: ${e.curProgress}%; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? "none" : "width 1s linear"}; background: ${this._dominantColor}"></div>
                            <div class="seek-handle" style="left: ${e.handleLeft}; transition: ${this._isDragging || this._optimisticSeekPercent !== null || this._isSeeking ? "none" : "left 1s linear"}; transform: translate(-50%, -50%) ${this._isDragging ? "scale(1.3)" : "scale(1)"}; background: ${this._dominantColor}"></div>
                        </div>
                    </div>

                    ${this._config.show_time && e.durationSeconds > 0 ? l`
                        <div class="timestamps">
                            <span class="time-elapsed">${this._formatSeconds(e.displayPositionSeconds)}</span>
                            <span class="time-remaining">${this._formatSeconds(-(e.durationSeconds - e.displayPositionSeconds))}</span>
                        </div>
                    ` : p}
                </div>
                ${this._renderTransferPopover(e.stateObj)}
            </ha-card>
        `;
  }
  async _fetchPhrases() {
    if (!(this._phrases.length > 0))
      try {
        const e = await fetch("/jellyha_static/phrases.json");
        e.ok && (this._phrases = await e.json());
      } catch (e) {
        console.warn("JellyHA: Could not fetch phrases.json", e);
      }
  }
  _renderEmpty() {
    this._fetchPhrases();
    const t = this.hass.themes?.darkMode ? "https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/dark_logo.png" : "https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/logo.png", i = "https://raw.githubusercontent.com/home-assistant/brands/master/custom_integrations/jellyha/icon.png";
    let a = d(this.hass.locale?.language || this.hass.language, "nothing_playing");
    if (this._phrases.length > 0) {
      const o = Math.floor(Date.now() / 864e5) % this._phrases.length;
      a = this._phrases[o];
      const r = this._config?.entity || "", n = fi(r), c = n ? `${n}_unwatched` : "";
      let h = c && this.hass.states[c] ? c : "";
      h || (h = Object.keys(this.hass.states).find((_) => _.startsWith("sensor.") && _.endsWith("_unwatched")) || "");
      const u = h ? this.hass.states[h].state : "0";
      a = a.replace(/\[number\]/g, u);
    }
    return l`
            <ha-card class="jellyha-now-playing empty-state">
                <div class="empty-top-actions">
                    ${this._renderRouletteButton()}
                    ${this._renderPowerButton()}
                </div>
                <div class="card-content">
                    <div class="logo-container full-logo">
                        <img src="${t}" alt="JellyHA Logo" />
                    </div>
                    <div class="logo-container mini-icon">
                        <img src="${i}" alt="JellyHA Icon" />
                    </div>
                    <p>${a}</p>
                </div>
            </ha-card>
        `;
  }
  _renderIdleShowcase() {
    if (this._idleItems.length === 0)
      return this._fetchingIdleItems || this._fetchIdleLibraryItems(), this._renderEmpty();
    const e = this._idleItems[this._currentIdleIndex];
    if (!e)
      return this._renderEmpty();
    this._idleTimer || this._startIdleTimer();
    const t = this._prevIdleIndex !== null ? this._idleItems[this._prevIdleIndex] : null, i = this.hass.locale?.language || this.hass.language;
    return this._config.idle_display_mode === "card" ? this._renderIdleCardMode(e, t, i) : this._renderIdleBackdropMode(e, t, i);
  }
  _getItemFromLatestSensor(e) {
    if (!this.hass?.states) return null;
    const t = this._config?.entity || "";
    let i = "jellyha";
    if (t.startsWith("media_player.")) {
      const r = t.replace(/^media_player\./, "");
      i = r.includes("_") ? r.substring(0, r.lastIndexOf("_")) : r;
    }
    const a = e === "movie" ? `sensor.${i}_latest_movie` : `sensor.${i}_latest_episode`, s = this.hass.states[a] || this.hass.states[`sensor.jellyha_latest_${e}`];
    if (!s || !s.attributes || s.state === "unavailable" || s.state === "unknown")
      return null;
    const o = s.attributes;
    return {
      id: o.item_id || s.state,
      name: o.title || o.name || s.state,
      type: e === "movie" ? "Movie" : "Episode",
      year: o.year,
      description: o.overview || o.description,
      genres: o.genres || [],
      rating: o.rating,
      community_rating: o.community_rating,
      official_rating: o.official_rating,
      critic_rating: o.critic_rating,
      runtime_minutes: o.runtime_minutes,
      poster_url: o.poster_url,
      series_poster_url: o.series_poster_url,
      backdrop_url: o.backdrop_url,
      series_name: o.series_name,
      season: o.season,
      episode: o.episode,
      date_added: o.date_added,
      dynamic_range: o.dynamic_range,
      resolution: o.resolution,
      jellyfin_url: o.jellyfin_url || ""
    };
  }
  _renderIdleBackdropMode(e, t, i) {
    const a = F(e.backdrop_url || e.poster_url, 960), s = t ? F(t.backdrop_url || t.poster_url, 960) : "", o = e.community_rating ?? e.rating, r = typeof o == "number" && !isNaN(o) && o > 0 ? o.toFixed(1) : o ? String(o) : "", n = e.runtime_minutes ? xe(e.runtime_minutes) : "", c = e.genres && e.genres.length > 0 ? e.genres.slice(0, 3) : [], h = this._config.show_genres !== !1 ? c : [], u = this._config.show_media_type_badge !== !1 && this._config.badge_style !== "none", _ = this._config.badge_style || this._config.media_type_badge_style || "poster", m = u && _ === "inline", g = u && !m, b = e.type === "Movie", y = e.type === "Episode";
    e.type;
    const v = e.season, w = e.episode, x = Number(v), k = Number(w), P = v != null && w != null && !isNaN(x) && !isNaN(k) && x >= 0 && k >= 0, T = y && P ? `S${String(x).padStart(2, "0")}E${String(k).padStart(2, "0")}` : "";
    let C = "", O = "";
    y ? (C = e.name || e.series_name || "", O = this._config.show_subtitle !== !1 && (e.series_name || e.tagline) || "") : (C = e.name || "", O = this._config.show_subtitle !== !1 && e.tagline || "");
    const X = this._idleItems.findIndex((A) => b ? A.type === "Movie" : y ? A.type === "Episode" : A.type === "Series" || A.type !== "Movie" && A.type !== "Episode") === this._currentIdleIndex, Z = this._config.idle_content_source === "latest_movie" || this._config.idle_content_source === "latest_episode" || this._config.idle_content_source === "latest_both" || this._config.idle_content_source === "recent" && X, J = y && !!T, M = Z && J ? T : null, S = b ? "movie" : y ? "episode" : "series", L = Z ? b ? d(i, "card.latest_movie_badge") || "LATEST MOVIE" : y ? d(i, "card.latest_episode_badge") || "LATEST EPISODE" : d(i, "card.latest_series_badge") || "LATEST SERIES" : b ? d(i, "movie") || "Movie" : J ? T : d(i, "episode") || "Episode";
    return l`
            <ha-card class="jellyha-now-playing has-background idle-showcase-card">
                <div class="idle-backdrop-container">
                    <img class="idle-backdrop-img" src="${a}" alt="${e.name}" />
                    ${s ? l`
                        <img class="idle-backdrop-img prev-backdrop ${this._idleFadeOut ? "fade-out" : ""}" src="${s}" alt="" />
                    ` : p}
                    <div class="idle-backdrop-scrim"></div>
                </div>

                <div class="idle-backdrop-top-actions">
                    ${g ? l`
                        <span class="media-type-badge idle-backdrop-top-badge ${Z ? "latest-badge" : ""} ${S}">${L}</span>
                        ${M ? l`
                            <span class="media-type-badge idle-backdrop-top-badge ${S}">${M}</span>
                        ` : p}
                    ` : p}
                    ${this._renderRouletteButton()}
                    ${this._renderPowerButton()}
                </div>

                <div class="idle-bottom-content">
                    <div class="title-row">
                        ${this._config.show_title !== !1 ? l`
                            <h2 class="idle-title">${C}</h2>
                        ` : p}
                    </div>
                    ${O ? l`
                        <div class="subtitle-row">
                            <span class="subtitle">${O}</span>
                        </div>
                    ` : p}
                    ${this._renderMetaRow({
      badge: m ? l`
                            <span class="media-type-badge inline-badge ${Z ? "latest-badge" : ""} ${S}">${L}</span>
                            ${M ? l`
                                <span class="media-type-badge inline-badge ${S}">${M}</span>
                            ` : p}
                        ` : p,
      year: this._config.show_year !== !1 && e.year ? e.year : void 0,
      runtime: this._config.show_runtime !== !1 && n ? n : void 0,
      rating: this._config.show_ratings !== !1 && r ? r : void 0,
      genres: h,
      isInline: !0
    })}
                    ${this._config.show_description !== !1 && e.description ? l`
                        <p class="idle-overview">${e.description}</p>
                    ` : p}
                </div>
            </ha-card>
        `;
  }
  _renderIdleCardMode(e, t, i) {
    const a = F(e.backdrop_url || e.poster_url, 960), s = t ? F(t.backdrop_url || t.poster_url, 960) : "", o = this._config.use_series_image && e.series_poster_url ? e.series_poster_url : e.poster_url || e.backdrop_url, r = F(o, 320), n = t && this._config.use_series_image && t.series_poster_url ? t.series_poster_url : t?.poster_url || t?.backdrop_url, c = n ? F(n, 320) : "", h = e.community_rating ?? e.rating, u = typeof h == "number" && !isNaN(h) && h > 0 ? h.toFixed(1) : h ? String(h) : "", _ = e.runtime_minutes ? xe(e.runtime_minutes) : "", m = this._config.show_runtime !== !1 && _ ? _ : "", g = this._config.show_ratings !== !1 && u ? u : "", b = e.genres && e.genres.length > 0 ? e.genres.slice(0, 3) : [], y = this._config.show_genres !== !1 ? b : [], v = this._config.badge_style || this._config.media_type_badge_style || "poster", w = this._config.show_media_type_badge !== !1 && v !== "none", x = w && v === "inline", k = e.type === "Movie", P = e.type === "Episode";
    e.type;
    const $ = e.season, T = e.episode, C = Number($), O = Number(T), X = $ != null && T != null && !isNaN(C) && !isNaN(O) && C >= 0 && O >= 0, J = P && X ? `S${String(C).padStart(2, "0")}E${String(O).padStart(2, "0")}` : "";
    let M = "", S = "";
    P ? (M = e.name || e.series_name || "", S = this._config.show_subtitle !== !1 && (e.series_name || e.tagline) || "") : (M = e.name || "", S = this._config.show_subtitle !== !1 && e.tagline || "");
    const L = this._idleItems.findIndex((q) => k ? q.type === "Movie" : P ? q.type === "Episode" : q.type === "Series" || q.type !== "Movie" && q.type !== "Episode") === this._currentIdleIndex, A = this._config.idle_content_source === "latest_movie" || this._config.idle_content_source === "latest_episode" || this._config.idle_content_source === "latest_both" || this._config.idle_content_source === "recent" && L, te = P && !!J, E = A && te ? J : null, z = k ? "movie" : P ? "episode" : "series", H = A ? k ? d(i, "card.latest_movie_badge") || "LATEST MOVIE" : P ? d(i, "card.latest_episode_badge") || "LATEST EPISODE" : d(i, "card.latest_series_badge") || "LATEST SERIES" : k ? d(i, "movie") || "Movie" : te ? J : d(i, "episode") || "Episode";
    return l`
            <ha-card class="jellyha-now-playing has-background idle-card-mode">
                <div class="idle-card-bg-container">
                    ${a ? l`
                        <img class="idle-card-bg-img" src="${a}" alt="" />
                    ` : p}
                    ${s ? l`
                        <img class="idle-card-bg-img prev-bg ${this._idleFadeOut ? "fade-out" : ""}" src="${s}" alt="" />
                    ` : p}
                    <div class="card-overlay"></div>
                </div>

                <div class="card-content">
                    <div class="main-container">
                        <div class="poster-container no-rewind">
                            <img class="idle-poster-img" src="${r}" alt="${e.name}" loading="eager" />
                            ${c ? l`
                                <img class="idle-poster-img prev-poster ${this._idleFadeOut ? "fade-out" : ""}" src="${c}" alt="" />
                            ` : p}
                            ${w && v === "poster" ? l`
                                <div class="poster-badge-group">
                                    <span class="poster-badge media-type-badge ${A ? "latest-badge" : ""} ${z}">${H}</span>
                                    ${E ? l`
                                        <span class="poster-badge media-type-badge ${z}">${E}</span>
                                    ` : p}
                                </div>
                            ` : p}
                            ${!x && g ? l`
                                <span class="poster-badge rating-badge rating-pill">
                                    <ha-icon icon="mdi:star"></ha-icon>
                                    <span>${g}</span>
                                </span>
                            ` : p}
                            ${!x && m ? l`
                                <span class="poster-badge runtime-badge genre-pill">
                                    <span>${m}</span>
                                </span>
                            ` : p}
                        </div>

                        <div class="info-container">
                            <div class="info-top">
                                <div class="title-row">
                                    ${this._config.show_title !== !1 ? l`
                                        <span class="title" title="${e.series_name ? `${e.series_name} - ${e.name}` : M}">${M}</span>
                                    ` : p}
                                    <div class="header-actions">
                                        ${w && v === "header" ? l`
                                            <span class="media-type-badge header-badge ${A ? "latest-badge" : ""} ${z}">${H}</span>
                                            ${E ? l`
                                                <span class="media-type-badge header-badge ${z}">${E}</span>
                                            ` : p}
                                        ` : p}
                                        ${this._renderRouletteButton()}
                                        ${this._renderPowerButton()}
                                    </div>
                                </div>
                                ${S ? l`
                                    <div class="subtitle-row">
                                        <span class="subtitle">${S}</span>
                                    </div>
                                ` : p}
                                ${this._renderMetaRow({
      badge: w && x ? l`
                                        <span class="media-type-badge inline-badge ${A ? "latest-badge" : ""} ${z}">${H}</span>
                                        ${E ? l`
                                            <span class="media-type-badge inline-badge ${z}">${E}</span>
                                        ` : p}
                                    ` : p,
      year: this._config.show_year !== !1 && e.year ? e.year : void 0,
      runtime: x ? m : void 0,
      rating: x ? g : void 0,
      genres: y,
      isInline: x
    })}
                                ${this._config.show_description !== !1 && e.description ? l`
                                    <div class="idle-card-desc">${e.description}</div>
                                ` : p}
                            </div>
                        </div>
                    </div>
                </div>
            </ha-card>
        `;
  }
  _renderSessionLine(e, t, i) {
    const a = Nt(this._config), s = [], o = /* @__PURE__ */ new Set();
    for (const n of a) {
      let c = "", h = !1;
      n === "user" ? (c = e, h = !0) : n === "device" ? c = t : n === "client" && (c = i), c && (n !== "user" && o.has(c) || (n !== "user" && o.add(c), s.push({ key: n, val: c, bold: h })));
    }
    if (s.length === 0) return p;
    const r = [];
    for (const n of s) {
      const c = r[r.length - 1];
      !n.bold && c && !c.bold ? c.text += ` · ${n.val}` : r.push({ text: n.val, bold: n.bold });
    }
    return l`<div class="client-line">${r.map((n, c) => l`${c > 0 ? " · " : ""}${n.bold ? l`<strong>${n.text}</strong>` : n.text}`)}</div>`;
  }
  _renderMetaRow(e) {
    const { badge: t, year: i, runtime: a, rating: s, genres: o = [], isInline: r = !0 } = e, n = ji(this._config), c = n.includes("year") && i ? String(i) : "", h = n.includes("runtime") && a ? String(a) : "", u = n.includes("rating") && s ? String(s) : "", _ = n.includes("genres") && o && o.length > 0 ? o : [], m = !!(t && t !== p), g = [];
    m && g.push({ kind: "badge", tpl: l`${t}` });
    for (const b of n)
      b === "year" && c ? g.push({ kind: "text", tpl: l`<span class="idle-meta-text meta-text meta-year">${c}</span>` }) : b === "runtime" && h ? g.push({ kind: "text", tpl: l`<span class="idle-meta-text meta-text meta-runtime">${h}</span>` }) : b === "rating" && u ? g.push({
        kind: "pill",
        tpl: l`<span class="idle-rating-pill rating-pill"><ha-icon icon="mdi:star"></ha-icon><span>${u}</span></span>`
      }) : b === "genres" && _.length > 0 && g.push({
        kind: "pill",
        tpl: l`${_.map((y) => l`<span class="genre-pill idle-genre-pill">${y}</span>`)}`
      });
    return g.length === 0 ? p : l`
            <div class="meta-line ${r ? "idle-meta-row" : ""}">
                ${g.map((b, y) => {
      const w = !!g[y + 1] && (b.kind === "badge" || b.kind === "text");
      return l`
                        ${b.tpl}
                        ${w ? l`<span class="idle-dot meta-dot">•</span>` : p}
                    `;
    })}
            </div>
        `;
  }
  _startIdleTimer() {
    if (this._stopIdleTimer(), !this._config?.idle_backdrop_cycle || this._idleItems.length <= 1) return;
    const e = Number(this._config.idle_cycle_interval), t = Math.max(5, !isNaN(e) && e > 0 ? e : 20);
    this._idleTimer = window.setInterval(() => {
      this._advanceIdleSlide();
    }, t * 1e3);
  }
  _stopIdleTimer() {
    this._idleTimer && (clearInterval(this._idleTimer), this._idleTimer = void 0);
  }
  _advanceIdleSlide() {
    if (!this.isConnected || !this._config?.idle_backdrop_cycle || this._idleItems.length <= 1) return;
    this._prevIdleIndex = this._currentIdleIndex, this._currentIdleIndex = (this._currentIdleIndex + 1) % this._idleItems.length, this._idleFadeOut = !0, this.requestUpdate();
    const e = (this._currentIdleIndex + 1) % this._idleItems.length, t = this._idleItems[e];
    if (t) {
      if (this._config?.idle_display_mode === "card" && t.poster_url) {
        const s = new Image();
        s.src = F(t.poster_url, 320);
      }
      const a = t.backdrop_url || t.poster_url;
      if (a) {
        const s = new Image();
        s.src = F(a, 960);
      }
    }
    setTimeout(() => {
      this._prevIdleIndex = null, this._idleFadeOut = !1, this.requestUpdate();
    }, 850);
  }
  async _fetchIdleLibraryItems() {
    if (!(!this.hass || this._fetchingIdleItems)) {
      this._fetchingIdleItems = !0;
      try {
        const e = this._config?.idle_content_source || "random";
        if (e === "latest_movie" || e === "latest_episode" || e === "latest_both") {
          const n = [];
          if (e === "latest_movie" || e === "latest_both") {
            const c = this._getItemFromLatestSensor("movie");
            c && n.push(c);
          }
          if (e === "latest_episode" || e === "latest_both") {
            const c = this._getItemFromLatestSensor("episode");
            c && n.push(c);
          }
          if (n.length > 0) {
            this._idleItems = n, this._currentIdleIndex = 0, this._prevIdleIndex = null, this._idleFadeOut = !1, this._startIdleTimer(), this.requestUpdate();
            return;
          }
        }
        const t = this._config?.entity || "";
        let i = Object.keys(this.hass?.states || {}).find(
          (n) => n.startsWith("sensor.jellyha") && n.endsWith("_library")
        );
        if (t.startsWith("media_player.")) {
          const n = t.replace(/^media_player\./, ""), h = `sensor.${n.includes("_") ? n.substring(0, n.lastIndexOf("_")) : n}_library`;
          this.hass?.states[h] && (i = h);
        }
        const a = e === "movies" || e === "series" ? e : this._config.idle_media_type || "both", s = this._config.idle_display_mode === "card", o = Math.max(1, this._config.idle_recent_limit || 15);
        let r = null;
        if (e === "recent") {
          let n = ["Movie", "Series"];
          a === "movies" ? n = ["Movie"] : a === "series" ? n = ["Series"] : a === "movies_episodes" ? n = ["Movie", "Episode"] : a === "episodes" && (n = ["Episode"]);
          try {
            const c = {
              type: "jellyha/get_latest_items",
              item_types: n,
              limit: Math.max(o * 3, 100)
            };
            i && (c.server_entity_id = i), t && (c.entity_id = t), r = await this.hass.callWS(c);
          } catch (c) {
            console.warn("[JellyHA] get_latest_items failed, falling back to get_items:", c);
          }
        }
        if (!r || !Array.isArray(r.items) || r.items.length === 0) {
          const n = {
            type: "jellyha/get_items"
          };
          i && (n.server_entity_id = i), t && (n.entity_id = t), r = await this.hass.callWS(n);
        }
        if (r && Array.isArray(r.items) && r.items.length > 0) {
          let n = r.items.filter((c) => s && !!c.poster_url || !!c.backdrop_url);
          if (a === "movies" ? n = n.filter((c) => c.type === "Movie") : a === "series" ? n = n.filter((c) => c.type === "Series" || c.type === "Episode") : a === "movies_episodes" ? n = n.filter((c) => c.type === "Movie" || c.type === "Episode") : a === "episodes" && (n = n.filter((c) => c.type === "Episode")), n.length > 0) {
            if (e === "recent") {
              n.sort((u, _) => {
                const m = u.date_added ? new Date(u.date_added).getTime() : 0;
                return (_.date_added ? new Date(_.date_added).getTime() : 0) - m;
              });
              const c = Math.max(1, this._config.idle_recent_limit || 15);
              let h = n.slice(0, c);
              if (a === "movies_episodes") {
                const u = h.some((m) => m.type === "Movie"), _ = h.some((m) => m.type === "Episode");
                if (!u) {
                  const m = n.find((g) => g.type === "Movie");
                  m && h.push(m);
                }
                if (!_) {
                  const m = n.find((g) => g.type === "Episode");
                  m && h.push(m);
                }
              } else if (a === "both") {
                const u = h.some((m) => m.type === "Movie"), _ = h.some((m) => m.type === "Series");
                if (!u) {
                  const m = n.find((g) => g.type === "Movie");
                  m && h.push(m);
                }
                if (!_) {
                  const m = n.find((g) => g.type === "Series");
                  m && h.push(m);
                }
              }
              this._idleItems = h;
            } else if (e === "latest_movie") {
              const c = n.find((h) => h.type === "Movie");
              this._idleItems = c ? [c] : n.slice(0, 1);
            } else if (e === "latest_episode") {
              const c = n.find((h) => h.type === "Episode" || h.type === "Series");
              this._idleItems = c ? [c] : n.slice(0, 1);
            } else
              this._idleItems = this._shuffleArray(n);
            this._currentIdleIndex = 0, this._prevIdleIndex = null, this._idleFadeOut = !1, this._startIdleTimer(), this.requestUpdate();
          }
        }
      } catch (e) {
        console.warn("[JellyHA] Failed to fetch library items for idle showcase:", e);
      } finally {
        this._fetchingIdleItems = !1;
      }
    }
  }
  _shuffleArray(e) {
    const t = [...e];
    for (let i = t.length - 1; i > 0; i--) {
      const a = Math.floor(Math.random() * (i + 1));
      [t[i], t[a]] = [t[a], t[i]];
    }
    return t;
  }
  _renderError(e) {
    return l`
            <ha-card class="error-state">
                <div class="card-content">
                    <p>${e}</p>
                </div>
            </ha-card>
        `;
  }
  _extractItemId(e) {
    const t = e.attributes;
    if (t.item_id) return String(t.item_id);
    const i = e.attributes.media_content_id || "", a = e.attributes.entity_picture || "", s = "[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", o = i.match(
      new RegExp(`(?:Videos|Items|Audio|stream\\/[a-zA-Z0-9_-]+(?:\\/(?:Videos|Audio))?)\\/(${s})`, "i")
    );
    if (o && o[1]) return o[1];
    const r = a.match(
      new RegExp(`(?:Items|image\\/[a-zA-Z0-9_-]+)\\/(${s})`, "i")
    );
    return r && r[1] ? r[1] : null;
  }
  _extractHlsToken(e) {
    const i = (e.attributes.media_content_id || "").match(/\/api\/jellyha\/hls\/([a-zA-Z0-9_-]+)\//i);
    return i && i[1] ? i[1] : null;
  }
  async _fetchMissingMetadata(e) {
    if (!(!e || this._resolvedMetadata[e] || this._fetchingMetadataId === e)) {
      this._fetchingMetadataId = e;
      try {
        const t = Object.keys(this.hass?.states || {}).find(
          (s) => s.startsWith("sensor.jellyha") && s.endsWith("_library")
        ), i = {
          type: "jellyha/get_item",
          item_id: e
        };
        t && (i.server_entity_id = t);
        const a = await this.hass.callWS(i);
        a && a.item ? this._resolvedMetadata[e] = a.item : this._resolvedMetadata[e] = {}, this.requestUpdate(), this._checkLayout();
      } catch {
      } finally {
        this._fetchingMetadataId = null;
      }
    }
  }
  async _fetchMissingMetadataByHlsToken(e) {
    if (!(!e || this._resolvedMetadata[e] || this._fetchingMetadataId === e)) {
      this._fetchingMetadataId = e;
      try {
        const t = await this.hass.callWS({
          type: "jellyha/get_item",
          hls_token: e
        });
        t && t.item ? this._resolvedMetadata[e] = t.item : this._resolvedMetadata[e] = {}, this.requestUpdate(), this._checkLayout();
      } catch {
      } finally {
        this._fetchingMetadataId = null;
      }
    }
  }
  _resolveImages(e, t) {
    const i = e.attributes;
    let a = i.series_image_url || t?.series_poster_url, s = i.image_url || t?.poster_url || t?.image_url;
    const o = (i.media_type || t?.type || e.attributes.media_content_type || "").toLowerCase(), r = i.series_title || e.attributes.media_series_title || t?.series_name, n = i.title || e.attributes.media_title || t?.name, c = o === "episode" || o === "tvshow" || !!r || e.attributes.media_season !== void 0 || t?.season !== void 0, h = e.attributes.media_content_id || "", u = e.attributes.entity_picture || "", _ = i.item_id || t?.id || h || r || e.entity_id;
    if (_ && this._resolvedImages[_] && (a || (a = this._resolvedImages[_].seriesImageUrl), s || (s = this._resolvedImages[_].episodeImageUrl)), !c || a && s)
      return { seriesImageUrl: a, episodeImageUrl: s };
    t && (t.series_poster_url && !a && (a = t.series_poster_url), (t.poster_url || t.image_url) && !s && (s = t.poster_url || t.image_url));
    const m = u.match(/(?:Items|image\/[a-zA-Z0-9_-]+)\/([a-zA-Z0-9_-]+)/i), g = m ? m[1] : null, b = i.item_id || null;
    return m && (g && b && g !== b && !a ? a = u : s || (s = u)), _ && (a || s) && (this._resolvedImages[_] = {
      ...this._resolvedImages[_],
      ...a ? { seriesImageUrl: a } : {},
      ...s ? { episodeImageUrl: s } : {}
    }), c && (!a || !s) && this._fetchingImageKey !== _ && this._fetchMissingImages(r, n, _), { seriesImageUrl: a, episodeImageUrl: s };
  }
  async _fetchMissingImages(e, t, i) {
    if (i) {
      this._fetchingImageKey = i;
      try {
        if (t) {
          const s = (await this.hass.callWS({
            type: "jellyha/search_media",
            query: t,
            media_type: "Episode",
            limit: 1
          }))?.items;
          if (s && s.length > 0) {
            const o = s[0], r = o.poster_url || o.image_url, n = o.series_poster_url;
            if (r || n) {
              this._resolvedImages[i] = {
                ...this._resolvedImages[i],
                ...r ? { episodeImageUrl: r } : {},
                ...n ? { seriesImageUrl: n } : {}
              }, this.requestUpdate();
              return;
            }
          }
        }
        if (e && !this._resolvedImages[i]?.seriesImageUrl) {
          const s = (await this.hass.callWS({
            type: "jellyha/search_media",
            query: e,
            media_type: "Series",
            limit: 1
          }))?.items;
          if (s && s.length > 0) {
            const o = s[0].poster_url || s[0].series_poster_url || s[0].image_url;
            o && (this._resolvedImages[i] = {
              ...this._resolvedImages[i],
              seriesImageUrl: o
            }, this.requestUpdate());
          }
        }
      } catch {
      } finally {
        this._fetchingImageKey = null;
      }
    }
  }
  _supportsRemote(e) {
    if (!e || this._config.show_controls === !1) return !1;
    const t = e.attributes;
    return !(e.entity_id.startsWith("media_player.") && t.supported_features !== void 0 && t.supported_features === 0);
  }
  async _handleControl(e) {
    this._haptic("light");
    const t = this._config.entity, i = this.hass.states[t];
    if (!i || !this._supportsRemote(i)) return;
    const a = t.startsWith("media_player.");
    if (e === "Pause" || e === "Unpause" || e === "Play" || e === "PlayPause") {
      const o = a ? i.state === "paused" : !!i.attributes.is_paused, r = e === "Pause" ? !0 : e === "PlayPause" ? !o : !1, n = r ? this._getCurrentPositionSeconds(i) : null;
      this._setOptimisticPaused(r, n);
    }
    if (a) {
      let o = "";
      if (e === "Pause" ? o = "media_pause" : e === "Unpause" || e === "Play" ? o = "media_play" : e === "PlayPause" ? o = "media_play_pause" : e === "Stop" ? o = "media_stop" : e === "NextTrack" ? o = "media_next_track" : e === "PreviousTrack" && (o = "media_previous_track"), o) {
        await this.hass.callService("media_player", o, {
          entity_id: t
        });
        return;
      }
    }
    const s = i?.attributes.session_id;
    s && await this.hass.callService("jellyha", "session_control", {
      entity_id: t,
      session_id: s,
      command: e
    });
  }
  async _handleRepeatMode(e, t) {
    let i = "RepeatAll", a = "all";
    t === "RepeatAll" || t === "all" ? (i = "RepeatOne", a = "one") : (t === "RepeatOne" || t === "one") && (i = "RepeatNone", a = "off");
    const s = this._config.entity;
    if (s.startsWith("media_player.")) {
      await this.hass.callService("media_player", "repeat_set", {
        entity_id: s,
        repeat: a
      });
      return;
    }
    await this.hass.callService("jellyha", "session_general_command", {
      entity_id: s,
      session_id: e,
      command: "SetRepeatMode",
      arguments: { RepeatMode: i }
    });
  }
  _haptic(e = "selection") {
    const t = new CustomEvent("haptic", {
      detail: e,
      bubbles: !0,
      composed: !0
    });
    this.dispatchEvent(t);
  }
  async _handleFavoriteToggle(e, t) {
    this._haptic();
    const i = !t;
    this._optimisticFavorites[e] = i, this.requestUpdate(), await this.hass.callService("jellyha", "update_favorite", {
      entity_id: this._config.entity,
      item_id: e,
      is_favorite: i
    });
  }
  get _targetPowerEntity() {
    return Pa(this._config);
  }
  _getActiveSegment(e, t, i) {
    const a = e.attributes, s = {
      intro: "Skip Intro",
      outro: "Skip Outro"
    }, o = a.media_segment_type, r = a.segment_end_seconds;
    if (o && typeof r == "number" && r > 0) {
      const c = String(o).toLowerCase();
      if (s[c])
        return { type: o, label: s[c], endSeconds: r };
    }
    const n = t?.media_segments;
    if (Array.isArray(n) && i >= 0)
      for (const c of n) {
        const h = Number(c?.start_seconds ?? -1), u = Number(c?.end_seconds ?? -1), _ = String(c?.type || "").toLowerCase();
        if (s[_] && h >= 0 && u > h && i >= h && i < u)
          return { type: c.type, label: s[_], endSeconds: u };
      }
    return null;
  }
  _renderSkipSegmentPill(e, t, i, a, s = !1) {
    if (!a || this._config.show_skip_segment === !1) return p;
    const o = this._getActiveSegment(e, t, i);
    if (!o) return p;
    const r = l`
            <button
                type="button"
                class="skip-segment-pill ${this._skippingSegment ? "skipping" : ""}"
                ?disabled=${this._skippingSegment}
                @click=${(n) => this._handleSkipSegment(n, e, o.endSeconds)}
                title="${o.label}"
            >
                ${this._skippingSegment ? l`<ha-icon icon="mdi:loading"></ha-icon>` : p}
                <span>${o.label}</span>
            </button>
        `;
    return s ? l`<div class="skip-segment-row">${r}</div>` : r;
  }
  async _handleSkipSegment(e, t, i) {
    if (e.stopPropagation(), !this._skippingSegment) {
      this._haptic("light"), this._skippingSegment = !0;
      try {
        const a = t.attributes, s = {
          entity_id: t.entity_id,
          end_seconds: i
        };
        a.session_id && (s.session_id = a.session_id), await this.hass.callService("jellyha", "skip_segment", s);
      } catch (a) {
        console.warn("[JellyHA] Skip segment failed:", a);
      } finally {
        setTimeout(() => {
          this._skippingSegment = !1;
        }, 600);
      }
    }
  }
  _getTransferTargets(e) {
    if (!this.hass?.states) return [];
    const t = this.hass.states[e], i = String(t?.attributes?.media_content_type || "").toLowerCase(), a = i === "music" || i === "audio", s = this._config.transfer_targets;
    let o;
    Array.isArray(s) && s.length > 0 ? o = s.filter((c) => c && c !== e && !!this.hass.states[c]) : o = Object.keys(this.hass.states).filter((c) => {
      if (!c.startsWith("media_player.") || c === e || c.endsWith("_library_browser") || c.endsWith("_media_browser")) return !1;
      const h = this.hass.states[c];
      if (!h || h.state === "unavailable") return !1;
      const u = h.attributes || {}, _ = u.mass_player_type !== void 0 || u.app_id === "music_assistant";
      if (!a && _) return !1;
      const m = c.startsWith("media_player.jellyha_device_"), g = u.app_id !== void 0 || u.device_class === "tv" || u.device_class === "speaker" || !!((u.supported_features || 0) & 512);
      return m || g;
    });
    const r = o.map((c) => {
      const h = this.hass.states[c], u = h?.attributes || {}, _ = String(u.friendly_name || u.device_name || c), m = c.startsWith("media_player.jellyha_"), g = u.app_id !== void 0 || c.toLowerCase().includes("chromecast") || c.toLowerCase().includes("cast"), b = u.icon || (m ? "mdi:television-play" : g ? "mdi:cast" : u.device_class === "tv" ? "mdi:television" : "mdi:cast");
      return { entity_id: c, name: _, state: h?.state || "unknown", icon: b, subtitle: void 0 };
    }).sort((c, h) => c.name.localeCompare(h.name)), n = /* @__PURE__ */ new Map();
    for (const c of r) {
      const h = c.name.toLowerCase();
      n.set(h, (n.get(h) || 0) + 1);
    }
    for (const c of r)
      (n.get(c.name.toLowerCase()) || 0) > 1 && (c.subtitle = c.entity_id.replace(/^media_player\./, ""));
    return r;
  }
  _renderAudioTrackSelector(e) {
    if (this._config?.show_audio_track_selector === !1) return p;
    const t = e.attributes, i = Array.isArray(t.sound_mode_list) ? t.sound_mode_list : [], a = String(
      t.media_type || e.attributes.media_content_type || ""
    ).toLowerCase();
    if (!e.entity_id.startsWith("media_player.") || !t.session_id || i.length < 2 || t.supports_remote_control === !1 || a === "audio" || a === "music" || !this._supportsRemote(e))
      return p;
    const s = this._selectingAudioMode || t.sound_mode, o = !!(s && i.includes(s)), r = this._selectingAudioMode !== null;
    return l`
            <div class="audio-track-selector">
                <ha-icon class="audio-track-icon" icon="mdi:headphones"></ha-icon>
                <select
                    class="audio-track-select"
                    aria-label="Audio track"
                    title="${s ? `Audio track: ${s}` : "Select audio track"}"
                    .value=${o && s ? s : ""}
                    ?disabled=${r}
                    @click=${(n) => n.stopPropagation()}
                    @change=${(n) => this._handleAudioTrackSelection(n, e)}
                >
                    ${o ? p : l`<option value="" ?selected=${!o} disabled>Audio track</option>`}
                    ${i.map((n) => l`<option value=${n} ?selected=${n === s}>${n}</option>`)}
                </select>
                <ha-icon class="audio-track-chevron" icon="mdi:chevron-down"></ha-icon>
            </div>
        `;
  }
  async _handleAudioTrackSelection(e, t) {
    const i = e.currentTarget;
    if (!i) return;
    const s = t.attributes.sound_mode || "", o = i.value;
    if (!o || o === s || this._selectingAudioMode !== null) {
      i.value = s;
      return;
    }
    this._haptic("light"), this._selectingAudioMode = o;
    try {
      await this.hass.callService("media_player", "select_sound_mode", {
        entity_id: t.entity_id,
        sound_mode: o
      });
    } catch (r) {
      console.warn("JellyHA: Failed to select audio track", r), i.value = s;
    } finally {
      this._selectingAudioMode = null;
    }
  }
  _renderTransferButton(e) {
    return this._config.show_transfer_button === !1 || this._getTransferTargets(e.entity_id).length === 0 ? p : l`
            <button
                type="button"
                class="header-action-btn transfer-btn ${this._transferMenuOpen ? "active" : ""}"
                title="Move playback to another device"
                @click=${(i) => {
      i.stopPropagation(), this._haptic("light"), this._transferError = null, this._transferMenuOpen = !this._transferMenuOpen;
    }}
            >
                <ha-icon icon="${this._transferringTarget ? "mdi:loading" : "mdi:cast-connected"}"></ha-icon>
            </button>
        `;
  }
  _renderTransferPopover(e) {
    if (!this._transferMenuOpen) return p;
    const t = this._getTransferTargets(e.entity_id);
    return t.length === 0 ? p : l`
            <div class="transfer-backdrop" @click=${(i) => {
      i.stopPropagation(), this._transferMenuOpen = !1, this._transferError = null;
    }}></div>
            <div class="transfer-popover" @click=${(i) => i.stopPropagation()}>
                <div class="transfer-popover-header">Move playback to</div>
                ${this._transferError ? l`<div class="transfer-error">${this._transferError}</div>` : p}
                <div class="transfer-target-list">
                    ${t.map((i) => l`
                        <button
                            type="button"
                            class="transfer-target-item ${this._transferringTarget === i.entity_id ? "busy" : ""}"
                            ?disabled=${!!this._transferringTarget}
                            @click=${(a) => this._handleTransferToTarget(a, e.entity_id, i.entity_id)}
                        >
                            <ha-icon icon="${this._transferringTarget === i.entity_id ? "mdi:loading" : i.icon}"></ha-icon>
                            <span class="transfer-target-text">
                                <span class="transfer-target-name">${i.name}</span>
                                ${i.subtitle ? l`<span class="transfer-target-sub">${i.subtitle}</span>` : p}
                            </span>
                            <span class="transfer-status-dot ${i.state === "playing" ? "playing" : i.state === "idle" || i.state === "paused" ? "ready" : "off"}"></span>
                        </button>
                    `)}
                </div>
            </div>
        `;
  }
  async _handleTransferToTarget(e, t, i) {
    if (e.stopPropagation(), !this._transferringTarget) {
      this._haptic("medium"), this._transferError = null, this._transferringTarget = i;
      try {
        await this.hass.callService("jellyha", "transfer_playback", {
          source_entity_id: t,
          target_entity_id: i,
          source_action: "stop",
          rewind_seconds: 2
        }), this._transferMenuOpen = !1;
      } catch (a) {
        console.warn("[JellyHA] Transfer playback failed:", a), this._transferError = a?.message || "Transfer failed";
      } finally {
        this._transferringTarget = null;
      }
    }
  }
  async _handlePowerClick(e) {
    e.stopPropagation(), this._haptic("light");
    const t = this._targetPowerEntity;
    if (!t || !this.hass) return;
    const i = Ut(this.hass, t, this._config?.power_state_entity);
    if ((i.isOn || !i.isStateless) && this._config.stop_on_power_off !== !1) {
      const a = this._config.entity, s = this.hass.states[a];
      s && (s.state === "playing" || s.state === "paused") && await this._handleControl("Stop");
    }
    this._powerActivating = !0, this.requestUpdate(), setTimeout(() => {
      this._powerActivating = !1, this.requestUpdate();
    }, 200), await Ta(this.hass, t, this._config?.power_state_entity);
  }
  _handlePowerKeydown(e) {
    (e.key === "Enter" || e.key === " ") && (e.preventDefault(), this._handlePowerClick(e));
  }
  _renderPowerButton() {
    const e = this._targetPowerEntity, t = this._config?.show_power_button !== !1 && this._config?.show_power !== !1;
    if (!e || !t || !this.hass) return p;
    const i = Ut(this.hass, e, this._config?.power_state_entity), a = i.isStateless ? "stateless-ready" : i.isOn ? "is-on" : "is-off", s = this._powerActivating ? "activating" : "", o = i.isOn ? "Power Off" : "Power On";
    return l`
            <div
                class="power-btn-hit-area"
                role="button"
                tabindex="0"
                aria-label=${o}
                title=${o}
                @click=${this._handlePowerClick}
                @keydown=${this._handlePowerKeydown}
            >
                <ha-icon-button
                    class="power-btn ${a} ${s}"
                    .label=${o}
                    tabindex="-1"
                >
                    <ha-icon icon="mdi:power"></ha-icon>
                </ha-icon-button>
            </div>
        `;
  }
  _renderRouletteButton() {
    if (!this.hass || this._config?.show_roulette === !1) return p;
    const e = this.hass.locale?.language || this.hass.language || "en", t = d(e, "roulette.title") || "Movie Roulette";
    return l`
            <div
                class="power-btn-hit-area roulette-btn-hit-area"
                role="button"
                tabindex="0"
                aria-label=${t}
                title=${t}
                @click=${(i) => {
      i.stopPropagation(), this._haptic("light"), this._openRoulette();
    }}
                @keydown=${(i) => {
      (i.key === "Enter" || i.key === " ") && (i.preventDefault(), i.stopPropagation(), this._haptic("light"), this._openRoulette());
    }}
            >
                <ha-icon-button
                    class="power-btn roulette-btn"
                    .label=${t}
                    tabindex="-1"
                >
                    <ha-icon icon="mdi:dice-multiple"></ha-icon>
                </ha-icon-button>
            </div>
        `;
  }
  _resolveRouletteLibraryEntity() {
    if (!this.hass) return;
    if (this._config?.roulette_entity && this.hass.states[this._config.roulette_entity])
      return this._config.roulette_entity;
    const e = this._config?.entity || "", t = fi(e);
    if (t) {
      const i = [
        `${t}_library`,
        `${t}_movies`,
        `${t}_media_library`
      ].find((a) => !!this.hass.states[a]);
      if (i) return i;
    }
    return Object.keys(this.hass.states).find(
      (i) => i.startsWith("sensor.") && (i.endsWith("_library") || i.endsWith("_movies")) && !!this.hass.states[i]?.attributes?.entry_id
    );
  }
  _getEffectivePlayTargets() {
    if (this._config?.enable_custom_play_actions)
      return this._config.modal_play_actions || [];
    const e = this.hass?.locale?.language || this.hass?.language || "en", t = [];
    if (this._config?.default_cast_device && t.push({
      type: "cast",
      name: "Cast to Chromecast",
      device: this._config.default_cast_device,
      icon: "mdi:cast"
    }), this._config?.default_client_device && t.push({
      type: "client",
      name: d(e, "editor.action_play_client") || "Play on Jellyfin Client",
      device: this._config.default_client_device,
      icon: "mdi:television-play"
    }), !this._config?.default_cast_device && !this._config?.default_client_device && this._config?.entity?.startsWith("media_player.")) {
      const i = this._config.entity, a = this.hass?.entities?.[i], s = a?.platform, o = this.hass?.states?.[i]?.attributes?.friendly_name;
      if (s === "cast")
        t.push({
          type: "cast",
          name: o ? `Cast to ${o}` : "Cast to Chromecast",
          device: i,
          icon: "mdi:cast"
        });
      else if (s === "jellyha" || i.startsWith("media_player.jellyha_")) {
        const r = a?.unique_id || "";
        (r.includes("_device_player_") || !r.includes("_media_browser") && !r.includes("_media_player_")) && t.push({
          type: "client",
          name: o || d(e, "editor.action_play_client") || "Play on Jellyfin Client",
          device: i,
          icon: "mdi:television-play"
        });
      }
    }
    return this._config?.enable_browser_player !== !1 && t.push({
      type: "browser",
      name: d(e, "modal.play_in_browser") || "Play in Browser",
      icon: "mdi:monitor"
    }), this._config?.modal_service && t.push({
      type: "script",
      name: Ae(this.hass, this._config.modal_service),
      service: this._config.modal_service,
      service_data: this._config.modal_service_data,
      icon: "mdi:play"
    }), t;
  }
  async _openRoulette() {
    if (!this.hass) return;
    const e = this._resolveRouletteLibraryEntity(), t = this._config?.entity || "";
    let i = [];
    const a = Date.now();
    if (this._rouletteItemsCache && a - this._rouletteItemsCache.fetchedAt < 3e5)
      i = this._rouletteItemsCache.items;
    else
      try {
        const s = { type: "jellyha/get_items" };
        e && (s.server_entity_id = e), (e || t) && (s.entity_id = e || t);
        const o = await this.hass.callWS(s);
        o?.items?.length && (i = o.items, this._rouletteItemsCache = { fetchedAt: a, items: o.items });
      } catch (s) {
        console.warn("[JellyHA] Failed to fetch library items for Movie Roulette:", s);
      }
    Li({
      items: i,
      playTargets: this._getEffectivePlayTargets(),
      lang: this.hass.locale?.language || this.hass.language || "en",
      onDetails: (s) => {
        this._showItemDetails(s, !0);
      }
    });
  }
  _showItemDetails(e, t = !1) {
    if (!this.hass) return;
    (!this._detailsModal || !this._detailsModal.isConnected) && (this._detailsModal = document.createElement("jellyha-item-details-modal"), document.body.appendChild(this._detailsModal)), this._detailsModal.hass = this.hass, t && this._detailsModal.addEventListener(
      "closed",
      () => Ri(),
      { once: !0 }
    );
    const i = this._resolveRouletteLibraryEntity();
    this._detailsModal.showDialog({
      item: e,
      hass: this.hass,
      defaultCastDevice: this._config?.default_cast_device,
      defaultClientDevice: this._config?.default_client_device,
      serverEntityId: i || this._config?.entity,
      subtitleMode: this._config?.subtitle_mode || "auto",
      subtitleLanguage: this._config?.subtitle_language,
      playTargets: this._getEffectivePlayTargets(),
      showEntityName: this._config?.show_entity_name ?? this._config?.show_modal_entity_name
    });
  }
  async _handleToggleMute() {
    this._haptic("light");
    const e = this._config?.volume_entity || this._config?.entity;
    !e || !this.hass || await Ia(this.hass, e);
  }
  _setOptimisticVolume(e, t) {
    if (this._optimisticVolumeTimers[e] && (clearTimeout(this._optimisticVolumeTimers[e]), delete this._optimisticVolumeTimers[e]), this._optimisticBaseVolume[e] === void 0 && this.hass?.states[e]) {
      const i = this.hass.states[e].attributes?.volume_level;
      typeof i == "number" && (this._optimisticBaseVolume[e] = Math.round(i * 100));
    }
    this._optimisticVolume = { ...this._optimisticVolume, [e]: t }, this.requestUpdate(), this._optimisticVolumeTimers[e] = setTimeout(() => {
      this._clearOptimisticVolume(e);
    }, 2e3);
  }
  _clearOptimisticVolume(e) {
    if (this._optimisticVolumeTimers[e] && (clearTimeout(this._optimisticVolumeTimers[e]), delete this._optimisticVolumeTimers[e]), delete this._optimisticBaseVolume[e], this._optimisticVolume[e] !== void 0) {
      const { [e]: t, ...i } = this._optimisticVolume;
      this._optimisticVolume = i, this.requestUpdate();
    }
  }
  async _handleVolumeStep(e) {
    this._haptic("light");
    const t = this._config?.volume_entity || this._config?.entity;
    if (!t || !this.hass) return;
    const i = this._optimisticVolume[t], a = Bt(this.hass, this._config?.volume_entity, this._config?.entity, i), s = this._optimisticVolume[t] ?? a.volumePercent, o = Math.max(0, Math.min(100, Math.round(s + e)));
    this._setOptimisticVolume(t, o), await Aa(this.hass, t, e / 100, s / 100);
  }
  _startVolumeDrag(e) {
    e.stopPropagation(), e.preventDefault();
    const t = e.currentTarget.closest(".volume-slider-track") || e.currentTarget;
    if (!t) return;
    t.setPointerCapture(e.pointerId), this._isVolumeDragging = !0, this._haptic("selection");
    const i = t.getBoundingClientRect(), a = Math.min(100, Math.max(0, Math.round((e.clientX - i.left) / i.width * 100)));
    this._dragVolumePercent = a;
    const s = this._config?.volume_entity || this._config?.entity;
    s && (this._optimisticVolume = { ...this._optimisticVolume, [s]: a }), this._lastHapticVolumeTick = Math.floor(a / 5);
  }
  _handleVolumeDrag(e) {
    if (!this._isVolumeDragging) return;
    e.stopPropagation();
    const t = e.currentTarget.closest(".volume-slider-track") || e.currentTarget;
    if (!t) return;
    const i = t.getBoundingClientRect(), a = Math.min(100, Math.max(0, Math.round((e.clientX - i.left) / i.width * 100)));
    this._dragVolumePercent = a;
    const s = this._config?.volume_entity || this._config?.entity;
    s && (this._optimisticVolume = { ...this._optimisticVolume, [s]: a });
    const o = Math.floor(a / 5);
    o !== this._lastHapticVolumeTick && (this._lastHapticVolumeTick = o, this._haptic("selection"));
  }
  async _endVolumeDrag(e) {
    if (!this._isVolumeDragging) return;
    e.stopPropagation();
    const t = e.currentTarget.closest(".volume-slider-track") || e.currentTarget;
    t && t.hasPointerCapture(e.pointerId) && t.releasePointerCapture(e.pointerId);
    const i = this._dragVolumePercent ?? 0;
    this._isVolumeDragging = !1, this._dragVolumePercent = null;
    const a = this._config?.volume_entity || this._config?.entity;
    a && this.hass && (this._setOptimisticVolume(a, i), await Bi(this.hass, a, i / 100));
  }
  _cancelVolumeDrag(e) {
    if (!this._isVolumeDragging) return;
    const t = e.currentTarget.closest(".volume-slider-track") || e.currentTarget;
    t && t.hasPointerCapture(e.pointerId) && t.releasePointerCapture(e.pointerId), this._isVolumeDragging = !1, this._dragVolumePercent = null;
    const i = this._config?.volume_entity || this._config?.entity;
    i && this._clearOptimisticVolume(i), this.requestUpdate();
  }
  _renderVolumeControls() {
    if (!(this._config?.show_volume === !0 || this._config?.show_volume !== !1 && !!this._config?.volume_entity) || !this.hass) return p;
    const t = this._config?.volume_entity || this._config?.entity, i = t ? this._optimisticVolume[t] : void 0, a = Bt(this.hass, this._config?.volume_entity, this._config?.entity, i), s = a.isMuted;
    let o;
    this._isVolumeDragging && this._dragVolumePercent !== null ? o = this._dragVolumePercent : t && this._optimisticVolume[t] !== void 0 ? o = this._optimisticVolume[t] : o = a.volumePercent;
    const r = this._config?.show_volume_step_buttons !== !1, n = typeof this._config?.volume_step == "number" && this._config.volume_step > 0 ? this._config.volume_step : 5, c = s ? "mdi:volume-mute" : o === 0 ? "mdi:volume-off" : o < 50 ? "mdi:volume-medium" : "mdi:volume-high";
    return l`
            <div class="volume-capsule ${r ? "" : "no-step-buttons"}">
                <ha-icon-button
                    class="volume-btn mute-btn ${s ? "muted" : ""}"
                    .label=${s ? "Unmute" : "Mute"}
                    title=${s ? "Unmute" : "Mute"}
                    @click=${this._handleToggleMute}
                >
                    <ha-icon icon="${c}"></ha-icon>
                </ha-icon-button>

                <div
                    class="volume-slider-track ${this._isVolumeDragging ? "dragging" : ""}"
                    @pointerdown=${this._startVolumeDrag}
                    @pointermove=${this._handleVolumeDrag}
                    @pointerup=${this._endVolumeDrag}
                    @pointercancel=${this._cancelVolumeDrag}
                >
                    <div
                        class="volume-slider-fill"
                        style="width: ${o}%; background: ${this._dominantColor}; transition: ${this._isVolumeDragging ? "none" : "width 200ms cubic-bezier(0.34, 1.28, 0.64, 1)"};"
                    ></div>
                    <div
                        class="volume-slider-thumb"
                        style="left: ${o}%; background: ${this._dominantColor}; transition: ${this._isVolumeDragging ? "transform 0.1s ease" : "left 200ms cubic-bezier(0.34, 1.28, 0.64, 1), transform 0.1s ease"};"
                    ></div>
                </div>

                <span class="volume-pct">${o}%</span>

                ${r ? l`
                    <ha-icon-button
                        class="volume-btn volume-step-btn"
                        .label=${`Decrease volume by ${n}%`}
                        title=${`-${n}%`}
                        @click=${() => this._handleVolumeStep(-n)}
                    >
                        <ha-icon icon="mdi:minus"></ha-icon>
                    </ha-icon-button>
                    <ha-icon-button
                        class="volume-btn volume-step-btn"
                        .label=${`Increase volume by ${n}%`}
                        title=${`+${n}%`}
                        @click=${() => this._handleVolumeStep(n)}
                    >
                        <ha-icon icon="mdi:plus"></ha-icon>
                    </ha-icon-button>
                ` : p}
            </div>
        `;
  }
  _getDragPercent(e) {
    const i = e.currentTarget.getBoundingClientRect();
    if (i.width <= 0) return 0;
    const a = e.clientX - i.left;
    return Math.max(0, Math.min(100, a / i.width * 100));
  }
  _startDrag(e) {
    const t = this._config.entity, i = this.hass?.states[t];
    if (!i || !this._supportsRemote(i)) return;
    e.currentTarget.setPointerCapture(e.pointerId), this._isDragging = !0, this._dragPercentage = this._getDragPercent(e), this._haptic("light");
  }
  _handleDrag(e) {
    this._isDragging && (this._dragPercentage = this._getDragPercent(e));
  }
  _cancelDrag(e) {
    if (!this._isDragging) return;
    const t = e.currentTarget;
    if (t?.releasePointerCapture)
      try {
        t.releasePointerCapture(e.pointerId);
      } catch {
      }
    this._isDragging = !1, this.requestUpdate();
  }
  _getDurationSeconds(e) {
    const t = e.attributes;
    if (t.duration_ticks && t.duration_ticks > 0)
      return t.duration_ticks / 1e7;
    const i = e.attributes.media_duration;
    return typeof i == "number" && i > 0 ? i : t.runtime_minutes && t.runtime_minutes > 0 ? t.runtime_minutes * 60 : 0;
  }
  _getCurrentPositionSeconds(e) {
    if (this._optimisticPaused === !0 && this._optimisticPausedPosition !== null)
      return this._optimisticPausedPosition;
    const t = e.attributes, i = this._getDurationSeconds(e);
    let a = 0, s;
    const o = e.attributes.media_position;
    typeof o == "number" ? (a = o, s = e.attributes.media_position_updated_at || e.last_updated) : typeof t.position_ticks == "number" ? (a = t.position_ticks / 1e7, s = e.last_updated) : typeof t.progress_percent == "number" && i > 0 && (a = t.progress_percent / 100 * i, s = e.last_updated);
    const r = e.entity_id.startsWith("media_player.");
    if ((this._optimisticPaused === !0 ? !1 : r ? e.state === "playing" : !t.is_paused && !!t.item_id) && s) {
      const c = new Date(s).getTime();
      if (!isNaN(c)) {
        const h = Math.max(0, (Date.now() - c) / 1e3), u = a + h;
        return i > 0 ? Math.min(i, Math.max(0, u)) : Math.max(0, u);
      }
    }
    return i > 0 ? Math.min(i, Math.max(0, a)) : Math.max(0, a);
  }
  async _endDrag(e) {
    if (!this._isDragging) return;
    const t = e.currentTarget;
    if (t?.releasePointerCapture)
      try {
        t.releasePointerCapture(e.pointerId);
      } catch {
      }
    this._isDragging = !1;
    const i = this._getDragPercent(e);
    this._setOptimisticSeek(i);
    const a = this._config.entity, s = this.hass.states[a];
    if (!s) return;
    const o = this._getDurationSeconds(s);
    if (o <= 0) return;
    const n = s.attributes.session_id;
    if (a.startsWith("media_player.")) {
      const h = Math.round(o * (i / 100));
      await this.hass.callService("media_player", "media_seek", {
        entity_id: a,
        seek_position: h
      });
      return;
    }
    if (!n) return;
    const c = Math.round(o * 1e7 * (i / 100));
    await this.hass.callService("jellyha", "session_seek", {
      entity_id: a,
      session_id: n,
      position_ticks: c
    });
  }
  _setOptimisticSeek(e) {
    this._optimisticSeekTimer && clearTimeout(this._optimisticSeekTimer), this._optimisticSeekPercent = e, this._isSeeking = !0, this._seekingTimer && clearTimeout(this._seekingTimer), this._seekingTimer = setTimeout(() => {
      this._isSeeking = !1, this.requestUpdate();
    }, 3e3), this.requestUpdate(), this._optimisticSeekTimer = setTimeout(() => {
      this._optimisticSeekPercent = null, this.requestUpdate();
    }, 6500);
  }
  _clearOptimisticSeek() {
    this._optimisticSeekTimer && (clearTimeout(this._optimisticSeekTimer), this._optimisticSeekTimer = void 0), this._seekingTimer && (clearTimeout(this._seekingTimer), this._seekingTimer = void 0), this._optimisticSeekPercent = null, this._isSeeking = !1;
  }
  _setOptimisticPaused(e, t = null) {
    this._optimisticPausedTimer && clearTimeout(this._optimisticPausedTimer), this._optimisticPaused = e, this._optimisticPausedPosition = e ? t : null, this._optimisticPausedTimer = setTimeout(() => {
      this._optimisticPaused = null, this._optimisticPausedPosition = null, this._optimisticPausedTimer = void 0;
    }, 4e3);
  }
  _clearOptimisticPaused() {
    this._optimisticPausedTimer && (clearTimeout(this._optimisticPausedTimer), this._optimisticPausedTimer = void 0), this._optimisticPaused = null, this._optimisticPausedPosition = null;
  }
  async _handleSeekRelative(e) {
    this._haptic("light");
    const t = this._config.entity, i = this.hass.states[t];
    if (!i || !this._supportsRemote(i)) return;
    const a = this._getDurationSeconds(i), s = this._getCurrentPositionSeconds(i), o = Math.max(
      0,
      a > 0 ? Math.min(a, s + e) : s + e
    );
    if (a > 0 && this._setOptimisticSeek(o / a * 100), t.startsWith("media_player.")) {
      await this.hass.callService("media_player", "media_seek", {
        entity_id: t,
        seek_position: Math.round(o)
      });
      return;
    }
    const n = i.attributes.session_id;
    n && await this.hass.callService("jellyha", "session_seek", {
      entity_id: t,
      session_id: n,
      position_ticks: Math.round(o * 1e7)
    });
  }
  async _handlePosterRewind() {
    const e = this._config.entity, t = this.hass.states[e];
    !t || !this._supportsRemote(t) || (this._rewindActive = !0, setTimeout(() => {
      this._rewindActive = !1;
    }, 1e3), this._haptic("selection"), await this._handleSeekRelative(-20));
  }
  _startLongPress() {
    const e = Date.now(), t = 800;
    this._haptic("selection");
    const i = () => {
      const a = Date.now() - e;
      if (this._longPressProgress = Math.min(a / t, 1), this._longPressProgress >= 1) {
        this._longPressConsumed = !0, this._handleControl("Stop"), this._haptic("success"), navigator.vibrate && navigator.vibrate(50), this._stopPulse = !0, setTimeout(() => {
          this._stopPulse = !1;
        }, 600), this._endLongPress();
        return;
      }
      this._longPressRaf = requestAnimationFrame(i);
    };
    this._longPressRaf = requestAnimationFrame(i);
  }
  _endLongPress() {
    this._longPressRaf && (cancelAnimationFrame(this._longPressRaf), this._longPressRaf = null), this._longPressProgress = 0;
  }
  _extractDominantColor(e) {
    const t = Gt(e, (i) => {
      this._dominantColor = i;
    });
    t && (this._dominantColor = t);
  }
  connectedCallback() {
    super.connectedCallback(), this._resizeObserver = new ResizeObserver(() => {
      this._checkLayout();
    }), this._resizeObserver.observe(this), this._startProgressTimer(), this._visibilityHandler = () => {
      document.hidden ? this._stopIdleTimer() : this._config?.idle_backdrop_cycle && this._idleItems.length > 1 && this._startIdleTimer();
    }, document.addEventListener("visibilitychange", this._visibilityHandler), this._config?.idle_backdrop_cycle && (this._idleItems.length > 1 && !this._idleTimer ? this._startIdleTimer() : this._idleItems.length === 0 && !this._fetchingIdleItems && this.hass && this._fetchIdleLibraryItems());
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._resizeObserver && this._resizeObserver.disconnect(), this._layoutCheckRaf && (cancelAnimationFrame(this._layoutCheckRaf), this._layoutCheckRaf = null), this._stopProgressTimer(), this._endLongPress(), this._stopIdleTimer(), this._detailsModal && this._detailsModal.isConnected && (this._detailsModal.remove(), this._detailsModal = null), this._seekingTimer && (clearTimeout(this._seekingTimer), this._seekingTimer = void 0), this._optimisticSeekTimer && (clearTimeout(this._optimisticSeekTimer), this._optimisticSeekTimer = void 0), this._optimisticPausedTimer && (clearTimeout(this._optimisticPausedTimer), this._optimisticPausedTimer = void 0);
    for (const e of Object.keys(this._optimisticVolumeTimers))
      clearTimeout(this._optimisticVolumeTimers[e]);
    this._optimisticVolumeTimers = {}, this._optimisticBaseVolume = {}, this._visibilityHandler && (document.removeEventListener("visibilitychange", this._visibilityHandler), this._visibilityHandler = void 0);
  }
  _startProgressTimer() {
    this._stopProgressTimer(), this._progressTimer = window.setInterval(() => {
      if (!this.isConnected || !this.hass || !this._config?.entity) return;
      const e = this.hass.states[this._config.entity];
      if (!e) return;
      (this._config.entity.startsWith("media_player.") ? e.state === "playing" : !e.attributes?.is_paused && !!e.attributes?.item_id) && !this._isDragging && this._optimisticPaused !== !0 && this.requestUpdate();
    }, 1e3);
  }
  _stopProgressTimer() {
    this._progressTimer && (clearInterval(this._progressTimer), this._progressTimer = void 0);
  }
  updated(e) {
    if (super.updated(e), this._checkLayout(), e.has("hass")) {
      if (this._optimisticPaused !== null && this._config?.entity) {
        const i = this.hass?.states[this._config.entity];
        i && (this._config.entity.startsWith("media_player.") ? i.state === "paused" : !!i.attributes.is_paused) === this._optimisticPaused && this._clearOptimisticPaused();
      }
      if (this._optimisticSeekPercent !== null && !this._isDragging && this._config?.entity) {
        const i = this.hass?.states[this._config.entity];
        if (i) {
          const a = this._getDurationSeconds(i);
          if (a > 0) {
            const s = this._getCurrentPositionSeconds(i), o = Math.min(100, Math.max(0, s / a * 100));
            Math.abs(o - this._optimisticSeekPercent) <= 2.5 && this._clearOptimisticSeek();
          }
        }
      }
      const t = this._config?.volume_entity || this._config?.entity;
      if (t && this._optimisticVolume[t] !== void 0 && !this._isVolumeDragging) {
        const a = e.get("hass")?.states[t]?.attributes?.volume_level, s = this.hass?.states[t]?.attributes?.volume_level;
        if (s != null && typeof s == "number") {
          const o = Math.round(s * 100), r = this._optimisticBaseVolume[t], n = this._optimisticVolume[t];
          (o === n || r !== void 0 && o !== r || a !== void 0 && s !== a) && this._clearOptimisticVolume(t);
        }
      }
      if (this._config?.idle_backdrop_cycle) {
        if (this._idleItems.length === 0 && !this._fetchingIdleItems)
          this._fetchIdleLibraryItems();
        else if (this._config.idle_content_source === "latest_movie" || this._config.idle_content_source === "latest_episode" || this._config.idle_content_source === "latest_both") {
          const i = this._config.idle_content_source === "latest_movie" || this._config.idle_content_source === "latest_both" ? this._getItemFromLatestSensor("movie") : null, a = this._config.idle_content_source === "latest_episode" || this._config.idle_content_source === "latest_both" ? this._getItemFromLatestSensor("episode") : null, s = this._idleItems.map((r) => r.id).join(","), o = [i?.id, a?.id].filter(Boolean).join(",");
          o && o !== s && !this._fetchingIdleItems && this._fetchIdleLibraryItems();
        }
      }
    }
    if (e.has("_config")) {
      this._checkLayout();
      const t = e.get("_config");
      if (!this._config?.idle_backdrop_cycle)
        this._stopIdleTimer();
      else {
        const i = !t || t.idle_display_mode !== this._config.idle_display_mode, a = !t || t.idle_media_type !== this._config.idle_media_type, s = !t || t.idle_content_source !== this._config.idle_content_source, o = !t || t.idle_recent_limit !== this._config.idle_recent_limit;
        i || a || s || o || this._idleItems.length === 0 ? (this._idleItems = [], this._stopIdleTimer(), this._fetchIdleLibraryItems()) : (t?.idle_cycle_interval !== this._config.idle_cycle_interval || !this._idleTimer) && this._startIdleTimer();
      }
    }
  }
  _checkLayout() {
    this._layoutCheckRaf && cancelAnimationFrame(this._layoutCheckRaf), this._layoutCheckRaf = requestAnimationFrame(() => {
      this._layoutCheckRaf = null, this._doLayoutCheck();
    });
  }
  _doLayoutCheck() {
    const e = this.getBoundingClientRect(), t = this.shadowRoot?.querySelector("ha-card");
    if (!t || e.height === 0) return;
    if (t.classList.contains("empty-state") || t.classList.contains("error-state")) {
      t.classList.remove("compact-height", "micro-height", "tall-narrow", "very-tall-narrow", "compact-width");
      return;
    }
    const i = e.height, a = e.width, s = t.classList.contains("compact-height") ? i <= 215 : i <= 205;
    t.classList.toggle("compact-height", s);
    const o = t.classList.contains("micro-height") ? i <= 135 : i <= 125;
    t.classList.toggle("micro-height", o);
    const r = t.classList.contains("tall-narrow") ? i >= 235 && a <= 405 : i >= 245 && a <= 395;
    t.classList.toggle("tall-narrow", r);
    const n = t.classList.contains("very-tall-narrow") ? i >= 295 && a <= 455 : i >= 305 && a <= 445;
    t.classList.toggle("very-tall-narrow", n);
    const c = t.classList.contains("compact-width") ? a <= 310 : a <= 300;
    t.classList.toggle("compact-width", c);
    const h = this.shadowRoot?.querySelector(".title-row") || this.shadowRoot?.querySelector(".title"), u = this.shadowRoot?.querySelector(".info-middle") || this.shadowRoot?.querySelector(".info-top"), _ = this.shadowRoot?.querySelector(".info-bottom"), m = this.shadowRoot?.querySelector(".info-container");
    if (!_) return;
    const g = _.getBoundingClientRect(), b = h ? h.getBoundingClientRect() : null, y = m ? m.getBoundingClientRect() : null, v = b ? b.bottom : y ? y.top + 32 : e.top + 32, w = g.top - v, x = g.bottom - (e.bottom - 2), k = x > 0 ? Math.max(0, w - x) : w, P = this._config?.entity ? this.hass?.states[this._config.entity] : null, $ = P?.attributes, T = P ? this._extractItemId(P) : null, C = T ? this._resolvedMetadata[T] : null, O = this._config?.show_subtitle !== !1, X = $?.series_title || $?.media_series_title || C?.series_name || "", J = !!(O && ($?.artist_name || $?.media_artist || X || C?.artist_name) || ""), M = this._config?.badge_style || this._config?.media_type_badge_style || "poster", L = this._config?.show_media_type_badge !== !1 && M !== "none" && M === "inline", A = this._config?.show_year !== !1 ? $?.release_year || $?.year || C?.year : "", te = $?.runtime_minutes || C?.runtime_minutes || 0, E = te > 0 ? xe(te) : "", z = this._config?.show_runtime !== !1 && L && E ? E : "", H = $?.community_rating ?? C?.community_rating ?? C?.rating, q = Number(H), ue = !isNaN(q) && q > 0 ? q.toFixed(1) : H ? String(H) : "", Me = this._config?.show_ratings !== !1 && L && ue ? ue : "", We = $?.genres && $.genres.length > 0 ? $.genres : C?.genres || [], _e = this._config?.show_genres !== !1 && We?.length ? We.slice(0, 3) : [], _t = _e.length > 0, ke = L || !!A || !!z || !!Me, Je = J ? s ? 20 : 22 : 0, ze = s ? 26 : 29, gt = s ? 25 : 27, ai = ke ? ze : 0, ge = Math.max(
      120,
      y && y.width > 0 ? y.width : g.width > 0 ? g.width : e.width - 140
    );
    let Q = 0;
    L && (Q += 60), A && (Q += (Q > 0 ? 18 : 0) + 36), z && (Q += (Q > 0 ? 18 : 0) + 48), Me && (Q += (Q > 0 ? 18 : 0) + 48);
    let $e = 0;
    if (_t) {
      let pe = Q, et = ke ? 0 : 1;
      for (let Re = 0; Re < _e.length; Re++) {
        const tt = Math.max(36, String(_e[Re]).length * 7.2 + 16), yt = pe > 0 ? Re === 0 && ke ? 18 : 8 : 0;
        pe > 0 && pe + yt + tt > ge ? (et++, pe = tt) : pe += yt + tt;
      }
      ke ? $e = et * gt : $e = ze + Math.max(0, et - 1) * gt;
    }
    const ce = $?.user_name || this.hass?.user?.name || "", Ge = this._config?.show_user !== !1 ? ce : "", mt = $?.client || P?.attributes?.app_name || P?.attributes?.friendly_name || "", Ye = this._config?.show_client !== !1 ? mt : "", ft = this._config?.show_device_name === !0 && $?.device_name || "", bt = [...new Set([ft, Ye].filter(Boolean))].join(" · "), Ke = !!(Ge || bt) ? s ? 18 : 22 : 0, Le = Je, Xe = Le + ai, me = Xe + $e, Ze = me + Ke, Se = this._overflowState === 0 && x <= 0 && u && u.clientHeight > 0 && u.scrollHeight <= u.clientHeight + 1 ? Math.max(k, Ze) : k - 2, Ce = this._overflowState;
    let ne = 4;
    Ze + (Ce > 0 ? 4 : 0) <= Se ? ne = 0 : me + (Ce > 1 ? 4 : 0) <= Se ? ne = 1 : Xe + (Ce > 2 ? 4 : 0) <= Se ? ne = 2 : Le + (Ce > 3 ? 4 : 0) <= Se ? ne = 3 : ne = 4, this._overflowState !== ne && (this._overflowState = ne);
  }
  _formatSeconds(e) {
    const t = e < 0, i = Math.floor(Math.abs(e)), a = Math.floor(i / 3600), s = Math.floor(i % 3600 / 60), o = i % 60, r = t ? "-" : "";
    return a > 0 ? `${r}${a}:${String(s).padStart(2, "0")}:${String(o).padStart(2, "0")}` : `${r}${s}:${String(o).padStart(2, "0")}`;
  }
  _formatTicks(e) {
    return this._formatSeconds(e / 1e7);
  }
};
j.styles = re`
        :host {
            display: block;
            height: 100%;
            width: 100%;
            background: none !important;
            position: relative;
            z-index: 2;
        }
        ha-card {
            height: 100%;
            min-height: 0;
            overflow: hidden;
            position: relative;
            background: var(--ha-card-background, var(--card-background-color, #fff));
            border-radius: var(--ha-card-border-radius, 12px);
            box-shadow: var(--ha-card-box-shadow, none);
            border: var(--ha-card-border, 1px solid var(--ha-card-border-color, var(--divider-color, #e0e0e0)));
            transition: background 0.3s ease-out, border-color 0.3s ease-out, box-shadow 0.3s ease-out;
            container-type: inline-size;
            container-name: now-playing;
            display: flex;
            flex-direction: column;
            box-sizing: border-box;
            padding: 0;
            width: 100%;
            margin: 0;
        }

        .jellyha-now-playing.has-background {
            background: transparent;
            color: white;
        }
        .jellyha-now-playing.has-background .meta-line,
        .jellyha-now-playing.has-background .client-line,
        .jellyha-now-playing.has-background .time-elapsed,
        .jellyha-now-playing.has-background .time-remaining,
        .jellyha-now-playing.has-background .card-header,
        .jellyha-now-playing.has-background ha-icon-button:not(.music-subtle-btn) {
            color: #fff !important;
            text-shadow: 0 1px 4px rgba(0,0,0,0.5);
        }
        .jellyha-now-playing.has-background .title,
        .jellyha-now-playing.has-background .subtitle {
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.75);
        }
        .jellyha-now-playing.has-background .poster-badge {
            box-shadow: 0 2px 4px rgba(0,0,0,0.3);
        }
        .jellyha-now-playing.has-background .playback-controls ha-icon-button {
            background: rgba(255, 255, 255, 0.15);
        }
        .jellyha-now-playing.has-background .playback-controls ha-icon-button:hover {
            background: rgba(255, 255, 255, 0.25);
        }
        .jellyha-now-playing.has-background .card-content {
            padding: 18px 20px 14px !important;
        }
        .card-background {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background-size: cover;
            background-position: center;
            filter: blur(5px) brightness(0.72);
            transform: scale(1.02);
            z-index: 0;
            transition: background-image 0.5s ease-in-out;
        }
        .card-overlay {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(to bottom, rgba(0, 0, 0, 0.22) 0%, rgba(0, 0, 0, 0.52) 100%);
            z-index: 1;
        }
        .card-content {
            position: relative;
            z-index: 2;
            padding: 20px !important;
            display: flex;
            flex-direction: column;
            gap: 16px;
            height: 100%;
            box-sizing: border-box;
            overflow: visible;
        }
        .card-header {
            font-size: 1.25rem;
            font-weight: 500;
            color: var(--primary-text-color);
            line-height: 1.2;
            flex: 0 0 auto;
        }
        .main-container {
            display: flex;
            gap: 20px;
            align-items: stretch;
            flex: 1;
            min-height: 0;
            overflow: visible;
        }

        /* --- Poster with overlay badges --- */
        .poster-container {
            flex: 0 0 auto;
            height: 100%;
            aspect-ratio: 2 / 3;
            max-height: 100%;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 8px 16px rgba(0,0,0,0.4);
            transition: transform 0.2s ease-in-out;
            position: relative;
            cursor: pointer;
        }
        .poster-container:hover {
            transform: scale(1.02);
        }
        .poster-container.no-rewind {
            cursor: default;
        }
        .poster-container.no-rewind:hover {
            transform: none;
        }
        .poster-container img {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }

        /* Poster overlay badges — matches Library Card style */
        .poster-badge {
            position: absolute;
            border-radius: 4px;
            color: #fff;
            z-index: 5;
            pointer-events: none;
            white-space: nowrap;
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }
        .poster-badge-group {
            position: absolute;
            top: 6px;
            left: 6px;
            display: inline-flex;
            flex-wrap: wrap;
            gap: 4px;
            z-index: 5;
            pointer-events: none;
            max-width: calc(100% - 12px);
        }
        .poster-badge-group .poster-badge {
            position: static !important;
        }
        .media-type-badge {
            top: 6px;
            left: 6px;
            padding: 2px 8px 1px 8px;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            text-transform: uppercase;
            letter-spacing: 0.3px;
            background: var(--primary-color);
            box-shadow: 0 2px 4px rgba(0,0,0,0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }
        .media-type-badge.movie,
        .media-type-badge.latest-badge.movie {
            background-color: #AA5CC3;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.series,
        .media-type-badge.episode,
        .media-type-badge.tvshow,
        .media-type-badge.latest-badge.series,
        .media-type-badge.latest-badge.episode,
        .media-type-badge.latest-badge.tvshow {
            background-color: #F2A218;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.audio,
        .media-type-badge.latest-badge.audio {
            background-color: #10B981;
            color: #ffffff;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
        }
        .media-type-badge.idle-backdrop-top-badge {
            position: absolute !important;
            top: 14px;
            right: 16px;
            left: auto !important;
            bottom: auto !important;
            z-index: 5;
            margin: 0 !important;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            letter-spacing: 0.3px;
            text-transform: uppercase;
            padding: 2px 8px 1px 8px;
            box-shadow: 0 2px 4px rgba(0, 0, 0, 0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
        }
        .media-type-badge.inline-badge {
            position: static !important;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            height: 22px;
            box-sizing: border-box;
            border-radius: 4px;
            font-size: 0.8rem;
            font-weight: 800;
            letter-spacing: 0.3px;
            text-transform: uppercase;
            padding: 1.5px 8px 0.5px 8px;
            line-height: 1;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.4);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
            flex-shrink: 0;
        }

        .rating-badge {
            bottom: 6px;
            right: 6px;
            position: absolute;
            z-index: 5;
        }
        .runtime-badge {
            bottom: 6px;
            left: 6px;
            position: absolute;
            z-index: 5;
        }

        /* Rewind overlay */
        .rewind-overlay {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.4);
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 10;
            animation: fadeIn 0.2s ease-out;
        }
        .rewind-overlay span {
            color: rgba(255, 255, 255, 0.95);
            font-weight: 700;
            font-size: 0.8rem;
            line-height: 1;
            letter-spacing: 0.5px;
            background: rgba(255, 255, 255, 0.15);
            backdrop-filter: blur(4px);
            -webkit-backdrop-filter: blur(4px);
            padding: 7px 10px 5px;
            border-radius: 20px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
            white-space: nowrap;
        }
        @keyframes fadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }
        @keyframes spin {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
        }
        .playback-controls .spinning ha-icon {
            animation: spin 1s linear infinite;
        }

        /* --- Info container --- */
        .info-container {
            flex: 1;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            align-self: stretch;
            min-height: 0;
            min-width: 0;
            overflow: hidden;
            position: relative;
        }
        .title-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            width: 100%;
            flex: 0 0 auto;
            position: relative;
            z-index: 10;
        }

        .title-row .title {
            flex: 1 1 auto;
            min-width: 0;
            margin: 0;
        }

        .header-actions {
            height: 26px;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
            margin: 0;
            position: relative;
            z-index: 10;
        }

        .title-row .header-actions {
            margin-left: auto;
        }

        .info-top,
        .info-middle {
            flex: 1 1 auto;
            min-height: 0;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            margin-bottom: 0;
            padding-bottom: 2px;
        }
        .header {
            margin-bottom: 0px;
            flex-shrink: 0;
            min-height: 0;
        }

        .media-type-badge.header-badge {
            position: static !important;
            flex-shrink: 0;
            margin-top: 6px;
            border-radius: 4px;
            font-size: 0.8rem;
            letter-spacing: 0.3px;
            padding: 2px 8px 1px 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.3);
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5) !important;
            pointer-events: none;
            align-self: flex-start;
        }

        /* 4-line text structure */
        .title {
            font-size: 1.3rem;
            font-weight: 700;
            line-height: 1.2;
            color: var(--card-dominant-color, var(--primary-text-color));
            margin-top: 2px;
            margin-bottom: 2px;
            overflow: hidden;
        }
        .subtitle {
            font-size: 1.05rem;
            color: var(--card-dominant-color, var(--secondary-text-color));
            font-weight: 400;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            margin-bottom: 6px;
        }
        .meta-line {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 5px 8px;
            font-size: 0.85rem;
            color: var(--secondary-text-color);
            opacity: 0.85;
            margin-top: 4px;
            margin-bottom: 3px;
            line-height: 1.2;
        }
        .meta-year,
        .meta-runtime {
            font-size: 0.85rem;
            font-weight: 500;
        }
        .meta-dot {
            opacity: 0.45;
            font-size: 0.72rem;
            line-height: 1;
        }
        ha-card:not(.has-background) .idle-meta-row,
        ha-card:not(.has-background) .meta-line {
            color: var(--secondary-text-color);
            text-shadow: none;
        }
        ha-card:not(.has-background) .idle-meta-text,
        ha-card:not(.has-background) .meta-text {
            color: var(--secondary-text-color);
        }
        ha-card:not(.has-background) .idle-dot,
        ha-card:not(.has-background) .meta-dot {
            color: var(--secondary-text-color);
        }
        ha-card:not(.has-background) .idle-genre-pill,
        ha-card:not(.has-background) .genre-pill {
            background: rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.08);
            border: 1px solid rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.14);
            color: var(--secondary-text-color);
            text-shadow: none;
        }
        .genre-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            height: 22px;
            box-sizing: border-box;
            background: rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.08);
            border: 1px solid rgba(var(--rgb-primary-text-color, 255, 255, 255), 0.14);
            padding: 0 7px;
            border-radius: 4px;
            font-size: 0.80rem;
            color: var(--secondary-text-color);
            line-height: 1;
            font-weight: 500;
            white-space: nowrap;
        }
        .has-background .genre-pill {
            background: rgba(255, 255, 255, 0.12);
            border: 1px solid rgba(255, 255, 255, 0.18);
            color: rgba(255, 255, 255, 0.92);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.6);
        }
        .client-line {
            font-size: 0.80rem;
            color: var(--secondary-text-color);
            opacity: 0.70;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            margin-top: 7px;
        }

        /* --- Info Bottom: Controls + Progress --- */
        .info-bottom {
            flex: 0 0 auto;
            width: 100%;
            margin-top: auto;
            z-index: 5;
        }

        /* Playback controls (centered) */
        .playback-controls {
            position: relative;
            display: flex;
            gap: 8px;
            align-items: center;
            justify-content: center;
            margin-bottom: 4px;
        }
        .playback-controls ha-icon-button:not(.music-subtle-btn) {
            --mdc-icon-button-size: 36px;
            --mdc-icon-size: 22px;
            color: var(--primary-text-color);
            background: rgba(var(--rgb-primary-text-color), 0.05);
            border-radius: 50%;
            transition: background 0.2s;
        }
        .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
            background: rgba(var(--rgb-primary-text-color), 0.1);
        }
        .playback-controls ha-icon-button ha-icon {
            display: flex;
            align-items: center;
            justify-content: center;
        }

        /* Play/Pause button slightly larger */
        .play-pause-wrapper {
            position: relative;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .play-pause-btn {
            --mdc-icon-button-size: 44px !important;
            --mdc-icon-size: 30px !important;
        }

        /* Stop ring SVG */
        .stop-ring {
            position: absolute;
            top: 50%;
            left: 50%;
            width: 44px;
            height: 44px;
            transform: translate(-50%, -50%);
            pointer-events: none;
            z-index: 10;
        }

        /* Subtle music controls (shuffle/repeat) */
        .music-subtle-btn {
            --mdc-icon-button-size: 36px !important;
            --mdc-icon-size: 20px !important;
            opacity: 0.35;
            background: transparent !important;
            border-radius: 50%;
            transition: opacity 0.2s, color 0.2s;
        }
        .music-subtle-btn:hover {
            opacity: 0.7;
        }
        .music-subtle-btn.active {
            color: var(--card-dominant-color, var(--primary-color)) !important;
            opacity: 1 !important;
            background: transparent !important;
        }

        /* Stop confirmed pulse animation */
        .play-pause-wrapper.stop-pulse {
            animation: stopPulse 0.5s ease-out;
            border-radius: 50%;
        }
        @keyframes stopPulse {
            0% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.5); }
            50% { transform: scale(1.15); box-shadow: 0 0 0 12px rgba(239, 68, 68, 0); }
            100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }

        /* --- Header Actions & Uniform Power Button --- */
        .header-actions {
            height: 26px;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            flex-shrink: 0;
            margin: 0;
        }
        .header-actions .media-type-badge.header-badge {
            margin-top: 0 !important;
            align-self: center !important;
        }
        .audio-track-selector {
            position: relative;
            display: inline-flex;
            align-items: center;
            height: 26px;
            min-width: 0;
            flex-shrink: 1;
            color-scheme: dark;
        }
        .audio-track-selector .audio-track-icon,
        .audio-track-selector .audio-track-chevron {
            position: absolute;
            z-index: 2;
            color: rgba(255, 255, 255, 0.9);
            pointer-events: none;
            --mdc-icon-size: 16px;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.5);
        }
        .audio-track-selector .audio-track-icon {
            left: 7px;
        }
        .audio-track-selector .audio-track-chevron {
            right: 5px;
            --mdc-icon-size: 14px;
        }
        .audio-track-select {
            appearance: none;
            -webkit-appearance: none;
            height: 26px;
            box-sizing: border-box;
            min-width: 84px;
            max-width: 150px;
            padding: 0 22px 0 26px;
            border: 1px solid rgba(255, 255, 255, 0.16);
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.12);
            backdrop-filter: blur(10px);
            -webkit-backdrop-filter: blur(10px);
            color: #ffffff;
            font: inherit;
            font-size: 0.74rem;
            font-weight: 600;
            line-height: 24px;
            cursor: pointer;
            outline: none;
            text-overflow: ellipsis;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.45);
        }
        .audio-track-select:hover,
        .audio-track-select:focus-visible {
            background: rgba(255, 255, 255, 0.2);
            border-color: rgba(255, 255, 255, 0.32);
        }
        .audio-track-select:disabled {
            opacity: 0.6;
            cursor: wait;
        }
        .audio-track-select option {
            background: #202534;
            color: #ffffff;
        }
        ha-card.compact-width .audio-track-select {
            max-width: 105px;
        }
        .idle-backdrop-top-actions {
            position: absolute;
            top: 14px;
            right: 16px;
            z-index: 5;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        .idle-backdrop-top-actions .media-type-badge.idle-backdrop-top-badge {
            position: static !important;
            margin: 0 !important;
        }
        .empty-top-actions {
            position: absolute;
            top: 14px;
            right: 16px;
            z-index: 5;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }

        .roulette-btn-hit-area .roulette-btn {
            color: #f5d27a;
            border-color: rgba(245, 200, 92, 0.38);
        }

        .roulette-btn-hit-area:hover .roulette-btn {
            color: #ffe082;
            background: rgba(245, 200, 92, 0.2);
            border-color: rgba(245, 200, 92, 0.65);
            box-shadow: none;
        }

        .power-btn-hit-area {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            position: relative;
            width: 26px;
            height: 26px;
            flex-shrink: 0;
            cursor: pointer;
            outline: none;
            -webkit-tap-highlight-color: transparent;
            z-index: 10;
        }
        .power-btn-hit-area::before {
            content: '';
            position: absolute;
            top: -11px;
            right: -11px;
            bottom: -11px;
            left: -11px;
            border-radius: 14px;
            cursor: pointer;
            z-index: 1;
        }
        .power-btn-hit-area:hover .power-btn {
            background: rgba(255, 255, 255, 0.2) !important;
            border-color: rgba(255, 255, 255, 0.28) !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        .power-btn-hit-area:active .power-btn {
            transform: scale(0.94) !important;
            transition: transform 0.08s ease;
        }
        .power-btn-hit-area:focus-visible .power-btn {
            outline: 2px solid var(--primary-color, #03a9f4) !important;
            outline-offset: 2px;
        }

        .power-btn {
            --mdc-icon-button-size: 26px !important;
            --mdc-icon-size: 16px !important;
            --mdc-ripple-color: transparent !important;
            --ha-ripple-color: transparent !important;
            --md-ripple-hover-color: transparent !important;
            --md-ripple-pressed-color: transparent !important;
            --md-ripple-focus-color: transparent !important;
            width: 26px !important;
            height: 26px !important;
            border-radius: 50% !important;
            overflow: hidden !important;
            background: rgba(255, 255, 255, 0.12) !important;
            border: 1px solid rgba(255, 255, 255, 0.16) !important;
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25);
            padding: 0 !important;
            margin: 0 !important;
            display: inline-flex !important;
            align-items: center !important;
            justify-content: center !important;
            cursor: pointer;
            outline: none !important;
            transition: background 0.15s ease, transform 0.08s ease, border-color 0.15s ease, box-shadow 0.15s ease;
            box-sizing: border-box !important;
            flex-shrink: 0;
            pointer-events: none;
            transform-origin: center center;
        }
        .power-btn ha-icon {
            --mdc-icon-size: 16px !important;
            width: 16px !important;
            height: 16px !important;
            display: flex !important;
            align-items: center !important;
            justify-content: center !important;
            margin: 0 !important;
            padding: 0 !important;
            line-height: 1 !important;
            transform-origin: center center;
        }
        .power-btn:hover {
            background: rgba(255, 255, 255, 0.2) !important;
            border-color: rgba(255, 255, 255, 0.28) !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
            outline: none !important;
        }
        .power-btn:focus,
        .power-btn:focus-visible {
            outline: none !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        ha-icon-button.power-btn::part(ripple) {
            display: none !important;
        }
        ha-icon-button.power-btn mwc-ripple,
        ha-icon-button.power-btn md-ripple {
            display: none !important;
        }
        ha-icon-button.power-btn::part(button) {
            padding: 0 !important;
            display: flex !important;
            align-items: center !important;
            justify-content: center !important;
            width: 100% !important;
            height: 100% !important;
        }
        .power-btn:active {
            transform: scale(0.94) !important;
            transition: transform 0.08s ease;
        }
        .power-btn.is-on,
        .jellyha-now-playing.has-background .power-btn.is-on {
            background: rgba(255, 255, 255, 0.75) !important;
            border: 1px solid rgba(255, 255, 255, 0.75) !important;
            color: #111111 !important;
            box-shadow: 0 1px 4px rgba(0, 0, 0, 0.25) !important;
        }
        .power-btn.is-on ha-icon {
            color: #111111 !important;
        }
        .power-btn-hit-area:hover .power-btn.is-on,
        .power-btn.is-on:hover {
            background: rgba(255, 255, 255, 0.88) !important;
            border-color: rgba(255, 255, 255, 0.88) !important;
            box-shadow: 0 1px 6px rgba(0, 0, 0, 0.35) !important;
            color: #000000 !important;
        }
        .power-btn-hit-area:hover .power-btn.is-on ha-icon,
        .power-btn.is-on:hover ha-icon {
            color: #000000 !important;
        }

        .power-btn.stateless-ready,
        .jellyha-now-playing.has-background .power-btn.stateless-ready {
            color: #ffffff !important;
        }
        .power-btn.stateless-ready ha-icon {
            color: #ffffff !important;
        }
        .power-btn.is-off,
        .jellyha-now-playing.has-background .power-btn.is-off {
            color: rgba(255, 255, 255, 0.45) !important;
        }
        .power-btn.is-off ha-icon {
            color: rgba(255, 255, 255, 0.45) !important;
        }
        .power-btn.activating {
            animation: powerTap 0.2s ease-out;
        }
        @keyframes powerTap {
            0% { transform: scale(0.94); }
            100% { transform: scale(1); }
        }

        /* --- Option 1 Capsule Volume Slider --- */
        .volume-capsule {
            height: 38px;
            box-sizing: border-box;
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 0 8px;
            background: rgba(255, 255, 255, 0.15);
            border-radius: 9999px;
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: none;
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28);
            margin-top: 4px;
            margin-bottom: 4px;
            width: 100%;
        }
        .volume-capsule.no-step-buttons {
            padding-right: 14px;
        }
        .volume-capsule.no-step-buttons .volume-pct {
            margin-right: 0;
        }
        .volume-btn {
            --mdc-icon-button-size: 28px !important;
            --mdc-icon-size: 18px !important;
            --mdc-ripple-color: transparent !important;
            --ha-icon-button-inactive-color: rgba(255, 255, 255, 0.85) !important;
            width: 28px !important;
            height: 28px !important;
            padding: 0 !important;
            margin: 0 !important;
            display: inline-flex !important;
            align-items: center;
            justify-content: center;
            border-radius: 50% !important;
            overflow: hidden !important;
            background: transparent !important;
            border: none !important;
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
            cursor: pointer;
            transition: background 0.15s ease, color 0.15s ease, transform 0.1s ease;
            flex-shrink: 0;
            box-sizing: border-box;
        }
        .volume-btn:hover {
            background: rgba(255, 255, 255, 0.18) !important;
            color: #ffffff !important;
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
        }
        .volume-btn:active {
            background: rgba(255, 255, 255, 0.28) !important;
            transform: scale(0.92) !important;
            box-shadow: none !important;
            filter: none !important;
        }
        ha-icon-button.volume-btn::part(ripple) {
            display: none !important;
        }
        ha-icon-button.volume-btn ha-icon {
            box-shadow: none !important;
            filter: none !important;
            text-shadow: none !important;
            background: transparent !important;
        }
        .mute-btn {
            color: #ffffff !important;
            --mdc-icon-size: 18px !important;
        }
        .mute-btn.muted,
        .mute-btn.muted ha-icon {
            color: #ef4444 !important;
        }
        .volume-step-btn,
        .jellyha-now-playing.has-background .volume-step-btn {
            --mdc-icon-button-size: 28px !important;
            --mdc-icon-size: 16px !important;
            width: 28px !important;
            height: 28px !important;
            color: rgba(255, 255, 255, 0.75) !important;
            border-radius: 50% !important;
            overflow: hidden !important;
        }
        .volume-step-btn ha-icon {
            color: rgba(255, 255, 255, 0.75) !important;
            background: transparent !important;
        }
        .volume-step-btn:hover,
        .volume-step-btn:hover ha-icon {
            color: #ffffff !important;
        }
        .volume-slider-track {
            flex: 1;
            height: 12px;
            background: rgba(255, 255, 255, 0.20);
            border-radius: 9999px;
            position: relative;
            cursor: pointer;
            touch-action: none;
            display: flex;
            align-items: center;
        }
        .volume-slider-fill {
            position: absolute;
            left: 0;
            top: 0;
            height: 100%;
            max-width: 100%;
            border-radius: 9999px;
            pointer-events: none;
            overflow: hidden;
        }
        .volume-slider-fill::after {
            content: '';
            position: absolute;
            right: 0;
            top: 0;
            bottom: 0;
            width: 28px;
            max-width: 100%;
            background: linear-gradient(to right, transparent 0%, rgba(0, 0, 0, 0.28) 100%);
            pointer-events: none;
        }
        .volume-slider-thumb {
            position: absolute;
            top: 50%;
            width: 14px;
            height: 14px;
            border-radius: 50%;
            transform: translate(-50%, -50%);
            box-shadow: -2px 0 6px rgba(0, 0, 0, 0.28), 0 1px 2px rgba(0, 0, 0, 0.2);
            filter: blur(0.5px);
            pointer-events: none;
            transition: transform 0.1s ease;
        }
        .volume-slider-track:hover .volume-slider-thumb,
        .volume-slider-track:active .volume-slider-thumb {
            transform: translate(-50%, -50%) scale(1.1);
        }
        .volume-slider-track.dragging .volume-slider-fill,
        .volume-slider-track.dragging .volume-slider-thumb {
            transition: none !important;
        }
        .volume-pct {
            font-size: 13px;
            font-weight: 600;
            color: rgba(255, 255, 255, 0.9);
            min-width: 32px;
            text-align: right;
            margin-left: 2px;
            margin-right: 2px;
            user-select: none;
            flex-shrink: 0;
            font-variant-numeric: tabular-nums;
        }

        /* --- Progress bar with seek handle --- */
        .progress-container {
            cursor: pointer;
            position: relative;
            width: 100%;
            padding: 4px 0;
            box-sizing: border-box;
            touch-action: none;
            z-index: 10;
        }
        .progress-container.readonly {
            cursor: default;
        }
        .progress-container.readonly .seek-handle {
            display: none;
        }
        .progress-bar {
            height: 6px;
            background: rgba(var(--rgb-primary-text-color), 0.12);
            border-radius: 0;
            overflow: visible;
            position: relative;
            backdrop-filter: blur(8px);
            -webkit-backdrop-filter: blur(8px);
        }
        .has-background .progress-bar {
            background: rgba(255, 255, 255, 0.15);
        }
        .progress-fill {
            height: 100%;
            border-radius: 0;
            transition: background-color 0.5s ease;
            background: var(--card-dominant-color, var(--primary-color));
            opacity: 0.65;
        }
        .seek-handle {
            position: absolute;
            top: 50%;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            transform: translate(-50%, -50%);
            background: var(--card-dominant-color, var(--primary-color));
            box-shadow: 0 0 4px rgba(0,0,0,0.3);
            pointer-events: none;
            transition: background-color 0.5s ease, transform 0.2s ease;
        }

        /* --- Timestamps below progress bar --- */
        .timestamps {
            display: flex;
            justify-content: space-between;
            margin-top: 2px;
            padding: 0;
            position: relative;
            z-index: 10;
        }
        .time-elapsed,
        .time-remaining {
            font-size: 0.75rem;
            color: var(--secondary-text-color);
            opacity: 0.85;
            font-variant-numeric: tabular-nums;
            white-space: nowrap;
        }

        /* --- Empty & Error states --- */
        .empty-state, .error-state {
            text-align: center;
            padding: 20px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            height: 100%;
            min-height: 140px;
            box-sizing: border-box;
        }
        .empty-state .card-content {
            padding: 0 !important;
            gap: 8px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            overflow: visible;
            height: auto;
            min-height: 0;
        }
        .empty-state .logo-container.mini-icon {
            display: none;
        }
        .empty-state .logo-container.full-logo {
            display: flex;
            justify-content: center;
            opacity: 0.9;
            margin-bottom: 4px;
        }
        .empty-state img {
            max-width: 200px;
            height: auto;
        }
        .empty-state p {
            margin: 0;
            color: var(--secondary-text-color);
            font-size: 0.9rem;
            opacity: 0.7;
        }


        /* Compact empty state */
        @container now-playing (max-width: 250px) {
            .empty-state {
                padding: 14px 10px !important;
                min-height: 120px !important;
            }
            .empty-state .logo-container.full-logo {
                display: none;
            }
            .empty-state .logo-container.mini-icon {
                display: flex;
                opacity: 0.9;
                margin-bottom: 8px;
            }
            .empty-state img {
                max-width: 64px;
            }
            .empty-state p {
                font-size: 0.85rem;
                line-height: 1.25;
            }
        }

        /* Adjust layout when narrow */
        @container now-playing (max-width: 320px) {
            .title {
                font-size: 1.25rem;
                margin-bottom: 2px;
            }
        }

        /* Adjust layout when very narrow / minimized */
        @container now-playing (max-width: 380px) {
            .main-container {
                gap: 12px;
            }
            .title {
                font-size: 1.1rem;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                overflow: hidden;
                white-space: normal;
            }
            .header-badge {
                font-size: 0.7rem;
                padding: 1px 5px;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        ha-card.compact-width .volume-slider-track,
        ha-card.tall-narrow .volume-slider-track,
        ha-card.very-tall-narrow .volume-slider-track,
        ha-card.micro-height .volume-slider-track,
        ha-card.compact-width .volume-slider-thumb,
        ha-card.tall-narrow .volume-slider-thumb,
        ha-card.very-tall-narrow .volume-slider-thumb,
        ha-card.micro-height .volume-slider-thumb,
        ha-card.compact-width .volume-slider-fill,
        ha-card.tall-narrow .volume-slider-fill,
        ha-card.very-tall-narrow .volume-slider-fill,
        ha-card.micro-height .volume-slider-fill {
            display: none !important;
        }
        ha-card.compact-width .volume-capsule,
        ha-card.tall-narrow .volume-capsule,
        ha-card.very-tall-narrow .volume-capsule,
        ha-card.micro-height .volume-capsule {
            gap: 6px !important;
            padding: 0 8px !important;
            margin-top: 6px !important;
            margin-bottom: 6px !important;
        }
        ha-card.compact-width .volume-pct,
        ha-card.tall-narrow .volume-pct,
        ha-card.very-tall-narrow .volume-pct,
        ha-card.micro-height .volume-pct {
            flex: 1 !important;
            text-align: center !important;
            margin: 0 !important;
        }

        ha-card:not(.empty-state):not(.error-state).compact-height .card-header {
            display: none !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .card-content,
        ha-card:not(.empty-state):not(.error-state).compact-height .jellyha-now-playing.has-background .card-content,
        .jellyha-now-playing.has-background ha-card:not(.empty-state):not(.error-state).compact-height .card-content {
            gap: 6px !important;
            padding: 10px 14px 8px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .title-row {
            gap: 6px !important;
            align-items: center !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .title {
            font-size: 1.25rem !important;
            line-height: 1.2 !important;
            margin: 0 !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .subtitle {
            font-size: 0.95rem !important;
            line-height: 1.2 !important;
            margin-bottom: 2px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .meta-line {
            margin-top: 2px !important;
            margin-bottom: 2px !important;
            gap: 3px 6px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .client-line {
            margin-top: 3px !important;
            line-height: 1.2 !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .header-actions {
            margin: 0 !important;
            height: 26px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .header-badge {
            margin-top: 0 !important;
            font-size: 0.75rem !important;
            padding: 1px 6px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .main-container {
            gap: 12px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .poster-container {
            min-height: 0;
            --short-badge-padding: 1px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .playback-controls {
            margin-bottom: 3px !important;
            gap: 8px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .volume-capsule {
            margin-top: 3px !important;
            margin-bottom: 3px !important;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .progress-container {
            padding: 2px 0 !important;
            position: relative;
            z-index: 10;
        }
        ha-card:not(.empty-state):not(.error-state).compact-height .timestamps {
            margin-top: 2px !important;
            line-height: 1.1 !important;
            position: relative;
            z-index: 10;
        }

        /* Ultra-Compact Micro Mode (Overlay controls on poster) */
        @container now-playing (max-width: 250px) {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.10rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0;
            }
            .progress-bar {
                height: 5px; /* Thicker bar */
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Height-Based Compact Mode */
        ha-card:not(.empty-state):not(.error-state).micro-height {
            .card-header {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Tall but Narrow Mode */
        ha-card:not(.empty-state):not(.error-state).tall-narrow {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.7) 0%, rgba(0,0,0,0.2) 20%, transparent 50%, rgba(0,0,0,0.2) 80%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 12px 10px 4px 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 4px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 2px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* Very Tall but Narrow Mode */
        ha-card:not(.empty-state):not(.error-state).very-tall-narrow {
            .card-header {
                display: none !important;
            }
            .poster-badge {
                display: none !important;
            }
            .info-top {
                display: flex !important;
                padding: 0 !important;
                margin: 0 !important;
            }
            .info-top .meta-line, .info-top .client-line {
                display: none !important;
            }
            .info-top .title {
                font-size: 1.25rem !important;
                line-height: 1.1;
                margin-bottom: 2px !important;
                color: var(--card-dominant-color, white) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                overflow: hidden;
                display: -webkit-box;
                -webkit-line-clamp: 2;
                -webkit-box-orient: vertical;
                white-space: normal !important;
            }
            .info-top .subtitle {
                font-size: 0.95rem !important;
                color: var(--card-dominant-color, rgba(255, 255, 255, 0.8)) !important;
                text-shadow: 0 1px 3px rgba(0,0,0,0.8) !important;
                margin-bottom: 0 !important;
                overflow: hidden;
                white-space: nowrap !important;
                text-overflow: ellipsis !important;
                opacity: 0.9;
            }
            .card-content {
                padding: 10px !important;
                justify-content: center;
                gap: 0;
            }
            .main-container {
                justify-content: center;
                gap: 0;
                position: relative;
                width: max-content;
                margin: 0 auto;
                border-radius: 8px;
                transition: transform 0.2s ease-in-out;
            }
            .main-container:hover {
                transform: scale(1.02);
            }
            .poster-container {
                flex: 0 0 auto !important;
                height: 100% !important;
                aspect-ratio: 2 / 3;
                box-shadow: 0 4px 12px rgba(0,0,0,0.5);
            }
            .poster-container:hover {
                transform: none;
            }
            .info-container {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                transform: none;
                background: linear-gradient(to bottom, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.3) 25%, transparent 45%, transparent 55%, rgba(0,0,0,0.4) 75%, rgba(0,0,0,0.7) 100%);
                display: flex;
                flex-direction: column;
                justify-content: space-between;
                border-radius: 8px;
                padding: 10px;
                box-sizing: border-box;
                pointer-events: none;
                z-index: 5;
                overflow: visible;
            }
            .info-bottom {
                pointer-events: auto;
                flex: 0 0 auto;
            }
            .playback-controls {
                margin-bottom: 8px;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn) {
                --mdc-icon-button-size: 36px;
                --mdc-icon-size: 24px;
                background: rgba(255, 255, 255, 0.25) !important;
                color: white !important;
            }
            .playback-controls ha-icon-button:not(.music-subtle-btn):hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .playback-controls .play-pause-btn {
                background: rgba(255, 255, 255, 0.25) !important;
            }
            .playback-controls .play-pause-btn:hover {
                background: rgba(255, 255, 255, 0.4) !important;
            }
            .progress-container {
                padding: 0 4px;
            }
            .progress-bar {
                height: 5px;
                border-radius: 2.5px;
            }
            .seek-handle {
                width: 10px;
                height: 10px;
            }
            .timestamps {
                margin-top: 5px;
                padding: 0 4px;
                justify-content: space-between !important;
            }
            .time-elapsed,
            .time-remaining {
                color: rgba(255, 255, 255, 0.8);
                text-shadow: 0 1px 3px rgba(0,0,0,0.5);
                font-size: 0.7rem;
            }
            .rewind-overlay span {
                font-size: 0.75rem !important;
                line-height: 1 !important;
                padding: 5px 8px 4px !important;
                white-space: nowrap;
            }
            .volume-slider-track,
            .volume-slider-thumb,
            .volume-slider-fill {
                display: none !important;
            }
            .volume-capsule {
                gap: 6px !important;
                padding: 0 8px !important;
                margin-top: 6px !important;
                margin-bottom: 6px !important;
            }
            .volume-pct {
                flex: 1 !important;
                text-align: center !important;
                margin: 0 !important;
            }
        }

        /* =========================================================================
           Ambient Idle Showcase Styles
           ========================================================================= */
        .idle-showcase-card {
            position: relative;
            min-height: 180px;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            justify-content: flex-end !important;
            box-sizing: border-box;
            cursor: default;
            user-select: none;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .idle-backdrop-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
        }

        .idle-backdrop-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            object-position: center;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-backdrop-img.prev-backdrop {
            z-index: 2;
        }

        .idle-backdrop-img.prev-backdrop.fade-out {
            opacity: 0;
        }

        .idle-backdrop-scrim {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(
                180deg,
                rgba(0, 0, 0, 0.35) 0%,
                rgba(0, 0, 0, 0) 25%,
                rgba(0, 0, 0, 0) 55%,
                rgba(0, 0, 0, 0.22) 72%,
                rgba(0, 0, 0, 0.55) 88%,
                rgba(0, 0, 0, 0.82) 100%
            );
            pointer-events: none;
            z-index: 3;
        }

        .idle-bottom-content {
            position: relative;
            z-index: 4;
            padding: 16px 20px 20px 20px;
            display: flex;
            flex-direction: column;
            gap: 0 !important;
            margin-top: auto;
        }

        ha-card .idle-title,
        .idle-title {
            margin: 0 !important;
            padding: 0 !important;
            font-size: 1.35rem;
            font-weight: 700;
            line-height: 1.2;
            color: #ffffff !important;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        ${Oi}

        .idle-overview {
            margin: 2px 0 0 0 !important;
            font-size: 12px !important;
            line-height: 1.35;
            color: rgba(255, 255, 255, 0.72);
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
        }

        .idle-card-mode {
            cursor: default;
        }

        .idle-card-mode .info-container {
            justify-content: flex-start;
        }

        .idle-card-mode .poster-container {
            position: relative;
            overflow: hidden;
        }

        .idle-card-mode .poster-container .idle-poster-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            border-radius: 8px;
        }

        .idle-card-mode .poster-container .idle-poster-img.prev-poster {
            z-index: 2;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-card-mode .poster-container .idle-poster-img.prev-poster.fade-out {
            opacity: 0;
        }

        .idle-card-mode .idle-card-bg-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
            z-index: 0;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .idle-card-mode .idle-card-bg-img {
            position: absolute;
            top: -5%;
            left: -5%;
            width: 110%;
            height: 110%;
            object-fit: cover;
            object-position: center;
            filter: blur(5px) brightness(0.72);
            opacity: 1;
        }

        .idle-card-mode .card-overlay {
            background: linear-gradient(to bottom, rgba(0, 0, 0, 0.22) 0%, rgba(0, 0, 0, 0.52) 100%);
        }

        .idle-card-mode .idle-card-bg-img.prev-bg {
            z-index: 1;
            opacity: 1;
            transition: opacity 0.8s ease-in-out;
            will-change: opacity;
        }

        .idle-card-mode .idle-card-bg-img.prev-bg.fade-out {
            opacity: 0;
        }

        .idle-card-mode .title {
            color: #ffffff !important;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.65);
            margin-top: 4px;
            margin-bottom: 0;
            line-height: 1.25;
        }

        .idle-showcase-card .subtitle-row,
        .idle-card-mode .subtitle-row {
            margin-top: 5px;
            margin-bottom: 0;
        }

        .idle-showcase-card .subtitle,
        .idle-card-mode .subtitle,
        .idle-bottom-content .subtitle {
            font-size: 1.05rem;
            font-weight: 400;
            color: rgba(255, 255, 255, 0.78);
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            margin: 0;
            line-height: 1.25;
            display: inline-block;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            max-width: 100%;
        }

        /* Movie / no subtitle: Title followed directly by meta row */
        .idle-card-mode .title-row + .meta-line,
        .idle-card-mode .title-row + .idle-meta-row,
        .idle-showcase-card .title-row + .idle-meta-row {
            margin-top: 8px !important;
            margin-bottom: 6px !important;
        }

        /* Episode / with subtitle: Subtitle row followed by meta row */
        .idle-card-mode .subtitle-row + .meta-line,
        .idle-card-mode .subtitle-row + .idle-meta-row,
        .idle-showcase-card .subtitle-row + .idle-meta-row {
            margin-top: 5px !important;
            margin-bottom: 6px !important;
        }

        .idle-card-desc {
            font-size: 12px !important;
            color: rgba(255, 255, 255, 0.72);
            line-height: 1.35;
            margin-top: 2px;
            display: -webkit-box;
            -webkit-line-clamp: 3;
            -webkit-box-orient: vertical;
            overflow: hidden;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
        }

        .idle-showcase-card .idle-meta-row,
        .idle-card-mode .idle-meta-row,
        .idle-card-mode .meta-line,
        .idle-showcase-card .meta-text,
        .idle-card-mode .meta-text,
        .idle-showcase-card .meta-dot,
        .idle-card-mode .meta-dot,
        .idle-showcase-card .rating-pill,
        .idle-card-mode .rating-pill,
        .idle-showcase-card .genre-pill,
        .idle-card-mode .genre-pill {
            font-size: 12px !important;
        }

        @container now-playing (max-width: 320px) {
            .idle-overview {
                display: none !important;
            }
            .idle-title {
                font-size: 1.15rem !important;
            }
        }

        @container now-playing (max-width: 250px) {
            .idle-meta-row .idle-genre-pill {
                display: none !important;
            }
            .idle-bottom-content {
                padding: 10px !important;
            }
            .idle-title {
                font-size: 1rem !important;
            }
        }

        /* =========================================================================
           Full Artwork Playback Mode Styles
           ========================================================================= */
        .full-art-playing-card {
            position: relative;
            height: 100%;
            min-height: 0;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            box-sizing: border-box;
            border-radius: var(--ha-card-border-radius, 12px);
            background: #111;
        }

        .full-art-playing-card .full-art-backdrop-container {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            overflow: hidden;
            pointer-events: none;
            z-index: 0;
        }

        .full-art-playing-card .full-art-hero-img {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            object-fit: cover;
            object-position: center center;
            opacity: 1;
            transition: opacity 0.5s ease;
        }

        .full-art-playing-card .full-art-hero-img.poster-source {
            object-position: center 15%;
        }

        .full-art-playing-card .full-art-hero-img.fit-contain {
            object-fit: contain !important;
            object-position: center center !important;
        }

        .full-art-playing-card .full-art-hero-img.fit-cover {
            object-fit: cover;
        }

        .full-art-playing-card.fit-contain {
            background: #000;
        }

        .full-art-playing-card .full-art-scrim {
            position: absolute;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: linear-gradient(
                180deg,
                rgba(0, 0, 0, 0.72) 0%,
                rgba(0, 0, 0, 0.45) 22%,
                rgba(0, 0, 0, 0.12) 42%,
                rgba(0, 0, 0, 0.45) 68%,
                rgba(0, 0, 0, 0.82) 88%,
                rgba(0, 0, 0, 0.95) 100%
            );
            pointer-events: none;
            z-index: 1;
        }

        .full-art-playing-card .full-art-top-overlay {
            position: relative;
            z-index: 3;
            display: flex;
            flex-direction: column;
            gap: 4px;
            padding: 12px 16px 0 16px;
            box-sizing: border-box;
        }

        .full-art-playing-card .full-art-top-overlay .card-header {
            margin: 0 0 2px 0;
            padding: 0;
            color: #fff;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            font-size: 1.05rem;
            font-weight: 500;
        }

        .full-art-playing-card .full-art-header-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            min-height: 28px;
        }

        .full-art-playing-card .full-art-header-row .title-row {
            display: flex;
            align-items: center;
            gap: 8px;
            flex: 1;
            min-width: 0;
            margin: 0;
        }

        .full-art-playing-card .full-art-header-row .title {
            font-size: 1.35rem;
            font-weight: 700;
            line-height: 1.2;
            color: #ffffff;
            text-shadow: 0 1px 3px rgba(0, 0, 0, 0.85);
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
            margin: 0;
        }

        .full-art-playing-card .full-art-header-row .header-actions {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-left: auto;
            flex-shrink: 0;
        }

        .full-art-playing-card .full-art-top-overlay .subtitle {
            font-size: 0.95rem;
            font-weight: 400;
            color: rgba(255, 255, 255, 0.85);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
            line-height: 1.2;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .full-art-playing-card .full-art-top-overlay .client-line {
            font-size: 0.8rem;
            color: rgba(255, 255, 255, 0.75);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
            line-height: 1.2;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .full-art-playing-card .full-art-overview {
            font-size: 12px;
            color: rgba(255, 255, 255, 0.75);
            line-height: 1.35;
            display: -webkit-box;
            -webkit-line-clamp: 2;
            -webkit-box-orient: vertical;
            overflow: hidden;
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.8);
        }

        .full-art-playing-card .full-art-bottom-overlay {
            position: relative;
            z-index: 3;
            padding: 8px 16px 12px 16px;
            display: flex;
            flex-direction: column;
            gap: 4px;
            margin-top: auto;
            box-sizing: border-box;
            flex-shrink: 0;
        }

        .full-art-playing-card .playback-controls {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 12px;
            margin: 2px 0;
            flex-shrink: 0;
        }

        .full-art-playing-card .volume-capsule {
            margin: 2px 0 !important;
            flex-shrink: 0;
        }

        .full-art-playing-card .progress-container {
            width: 100%;
            margin-top: 2px;
            flex-shrink: 0;
            box-sizing: border-box;
        }

        .full-art-playing-card .timestamps {
            display: flex;
            justify-content: space-between;
            font-size: 0.75rem;
            color: rgba(255, 255, 255, 0.85);
            text-shadow: 0 1px 2px rgba(0, 0, 0, 0.7);
            margin-top: 2px;
            margin-bottom: 2px;
            line-height: 1.2;
            flex-shrink: 0;
            padding: 0 2px;
            overflow: visible;
        }

        @container now-playing (max-width: 380px) {
            .full-art-playing-card .full-art-top-overlay {
                padding: 10px 12px 0 12px;
                gap: 3px;
            }
            .full-art-playing-card .full-art-header-row .title {
                font-size: 1.15rem;
            }
            .full-art-playing-card .full-art-bottom-overlay {
                padding: 6px 12px 10px 12px;
                gap: 3px;
            }
            .full-art-playing-card .playback-controls {
                gap: 6px;
            }
        }

        /* Skip Segment Pill (matches playback button aesthetic, anchored right so controls stay centered) */
        .skip-segment-row {
            display: flex;
            justify-content: flex-end;
            margin-bottom: 4px;
            flex-shrink: 0;
        }

        .skip-segment-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            height: 38px;
            box-sizing: border-box;
            padding: 0 16px;
            border-radius: 9999px;
            border: none;
            background: rgba(var(--rgb-primary-text-color), 0.08);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28);
            color: var(--primary-text-color);
            font-size: 0.84rem;
            font-weight: 600;
            letter-spacing: 0.01em;
            white-space: nowrap;
            flex-shrink: 0;
            cursor: pointer;
            transition: background 0.2s, transform 0.15s ease;
            animation: skipPillFadeIn 0.2s ease-out;
        }

        .playback-controls .skip-segment-pill {
            position: absolute;
            right: 0;
            top: 50%;
            transform: translateY(-50%);
        }

        .skip-segment-pill:hover:not(:disabled) {
            background: rgba(var(--rgb-primary-text-color), 0.15);
        }

        .jellyha-now-playing.has-background .skip-segment-pill,
        .full-art-playing-card .skip-segment-pill {
            background: rgba(255, 255, 255, 0.15);
            color: #ffffff;
            text-shadow: 0 1px 4px rgba(0, 0, 0, 0.5);
        }

        .jellyha-now-playing.has-background .skip-segment-pill:hover:not(:disabled),
        .full-art-playing-card .skip-segment-pill:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.25);
        }

        .skip-segment-pill:active:not(:disabled) {
            transform: scale(0.96);
        }

        .playback-controls .skip-segment-pill:active:not(:disabled) {
            transform: translateY(-50%) scale(0.96);
        }

        .skip-segment-pill ha-icon {
            --mdc-icon-size: 16px;
            flex-shrink: 0;
        }

        .skip-segment-pill span {
            line-height: 1.1;
        }

        .skip-segment-pill.skipping ha-icon {
            animation: spin 1s linear infinite;
        }

        @container now-playing (max-width: 420px) {
            .playback-controls .skip-segment-pill {
                padding: 0 11px;
                font-size: 0.68rem;
                white-space: normal;
                text-align: center;
                max-width: 78px;
                line-height: 1.08;
            }
        }

        @container now-playing (max-width: 300px) {
            .playback-controls .skip-segment-pill {
                padding: 0 8px;
                font-size: 0.62rem;
                max-width: 64px;
            }
        }

        @keyframes skipPillFadeIn {
            from { opacity: 0; }
            to { opacity: 1; }
        }

        /* Follow-Me Transfer Button & Popover */
        .title-row {
            margin-bottom: 4px;
        }

        .header-action-btn.transfer-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 26px;
            height: 26px;
            border-radius: 50%;
            border: 1px solid rgba(255, 255, 255, 0.16);
            background: rgba(255, 255, 255, 0.08);
            color: rgba(255, 255, 255, 0.9);
            cursor: pointer;
            padding: 0;
            flex-shrink: 0;
            transition: background 0.15s ease, border-color 0.15s ease, transform 0.15s ease;
        }

        .header-action-btn.transfer-btn:hover,
        .header-action-btn.transfer-btn.active {
            background: rgba(255, 255, 255, 0.2);
            border-color: rgba(255, 255, 255, 0.4);
        }

        .header-action-btn.transfer-btn ha-icon {
            --mdc-icon-size: 15px;
        }

        .transfer-backdrop {
            position: absolute;
            inset: 0;
            z-index: 40;
            background: rgba(0, 0, 0, 0.25);
        }

        .transfer-popover {
            position: absolute;
            top: 46px;
            right: 12px;
            z-index: 50;
            min-width: 210px;
            max-width: 260px;
            max-height: 220px;
            overflow-y: auto;
            border-radius: 12px;
            background: rgba(18, 22, 32, 0.92);
            backdrop-filter: blur(18px);
            -webkit-backdrop-filter: blur(18px);
            border: 1px solid rgba(255, 255, 255, 0.18);
            box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
            padding: 6px;
            color: #ffffff;
        }

        .transfer-popover-header {
            font-size: 0.72rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: rgba(255, 255, 255, 0.6);
            padding: 6px 10px 4px;
        }

        .transfer-target-list {
            display: flex;
            flex-direction: column;
            gap: 2px;
        }

        .transfer-target-item {
            display: flex;
            align-items: center;
            gap: 8px;
            width: 100%;
            padding: 7px 10px;
            border: none;
            border-radius: 8px;
            background: transparent;
            color: #ffffff;
            font-size: 0.84rem;
            text-align: left;
            cursor: pointer;
            transition: background 0.15s ease;
        }

        .transfer-target-item:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.14);
        }

        .transfer-target-item ha-icon {
            --mdc-icon-size: 18px;
            flex-shrink: 0;
            color: rgba(255, 255, 255, 0.85);
        }

        .transfer-target-item.busy ha-icon {
            animation: spin 1s linear infinite;
        }

        .transfer-error {
            font-size: 0.74rem;
            color: #fca5a5;
            background: rgba(239, 68, 68, 0.16);
            border: 1px solid rgba(239, 68, 68, 0.35);
            border-radius: 6px;
            padding: 5px 8px;
            margin: 2px 4px 6px;
            line-height: 1.3;
        }

        .transfer-target-text {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
        }

        .transfer-target-name {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .transfer-target-sub {
            font-size: 0.68rem;
            color: rgba(255, 255, 255, 0.55);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .transfer-status-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            flex-shrink: 0;
        }

        .transfer-status-dot.playing { background: #22c55e; }
        .transfer-status-dot.ready { background: #38bdf8; }
        .transfer-status-dot.off { background: rgba(255, 255, 255, 0.3); }

    `;
I([
  B({ attribute: !1 })
], j.prototype, "hass", 2);
I([
  f()
], j.prototype, "_config", 2);
I([
  f()
], j.prototype, "_rewindActive", 2);
I([
  f()
], j.prototype, "_overflowState", 2);
I([
  f()
], j.prototype, "_dominantColor", 2);
I([
  f()
], j.prototype, "_longPressProgress", 2);
I([
  f()
], j.prototype, "_stopPulse", 2);
I([
  f()
], j.prototype, "_isDragging", 2);
I([
  f()
], j.prototype, "_dragPercentage", 2);
I([
  f()
], j.prototype, "_optimisticSeekPercent", 2);
I([
  f()
], j.prototype, "_optimisticPaused", 2);
I([
  f()
], j.prototype, "_isSeeking", 2);
I([
  f()
], j.prototype, "_powerActivating", 2);
I([
  f()
], j.prototype, "_skippingSegment", 2);
I([
  f()
], j.prototype, "_transferMenuOpen", 2);
I([
  f()
], j.prototype, "_transferringTarget", 2);
I([
  f()
], j.prototype, "_transferError", 2);
I([
  f()
], j.prototype, "_selectingAudioMode", 2);
I([
  f()
], j.prototype, "_isVolumeDragging", 2);
I([
  f()
], j.prototype, "_dragVolumePercent", 2);
I([
  f()
], j.prototype, "_optimisticVolume", 2);
I([
  f()
], j.prototype, "_idleItems", 2);
I([
  f()
], j.prototype, "_currentIdleIndex", 2);
I([
  f()
], j.prototype, "_prevIdleIndex", 2);
I([
  f()
], j.prototype, "_idleFadeOut", 2);
j = I([
  ae("jellyha-now-playing-card")
], j);
var Ja = Object.defineProperty, Ga = Object.getOwnPropertyDescriptor, ti = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Ga(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Ja(t, i, s), s;
};
let pt = class extends G {
  setConfig(e) {
    this._config = { ...e };
  }
  _updateConfig(e, t) {
    if (!this._config) return;
    const i = { ...this._config, [e]: t };
    this._config = i, this.dispatchEvent(
      new CustomEvent("config-changed", {
        detail: { config: i },
        bubbles: !0,
        composed: !0
      })
    );
  }
  _renderSwitch(e, t, i) {
    return l`
            <label class="switch-row">
                <ha-switch
                    .checked=${t}
                    @change=${(a) => this._updateConfig(i, a.target.checked)}
                ></ha-switch>
                <span class="switch-label">${e}</span>
            </label>
        `;
  }
  render() {
    if (!this.hass || !this._config) return l``;
    const e = this._config.playback_target || "browser", t = this._config.layout || "list";
    return l`
            <div class="editor-container">
                <ha-expansion-panel outlined expanded>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:television-guide"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Entity & Layout</span>
                            <span class="panel-summary">${t === "grid" ? "Grid" : "List"} · ${this._config.title || "Live TV"}</span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${"JellyHA Sensor (Optional)"}
                            .value=${this._config.entity || ""}
                            .selector=${{
      entity: {
        filter: [{ integration: "jellyha", domain: "sensor" }]
      }
    }}
                            @value-changed=${(i) => this._updateConfig("entity", i.detail.value || void 0)}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Card Title"}
                            .value=${this._config.title ?? "Live TV"}
                            .selector=${{ text: {} }}
                            @value-changed=${(i) => this._updateConfig("title", i.detail.value ?? "")}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Layout"}
                            .value=${t}
                            .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "list", label: "Broadcast List (Recommended)" },
          { value: "grid", label: "Channel Grid" }
        ]
      }
    }}
                            @value-changed=${(i) => this._updateConfig("layout", i.detail.value)}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Max Channels (0 = All)"}
                            .value=${this._config.max_channels ?? 0}
                            .selector=${{
      number: {
        min: 0,
        max: 200,
        step: 1,
        mode: "box"
      }
    }}
                            @value-changed=${(i) => this._updateConfig("max_channels", Math.max(0, Number(i.detail.value) || 0))}
                        ></ha-selector>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:filter-variant"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Guide & Filtering</span>
                            <span class="panel-summary">
                                ${this._config.show_epg_only ? "EPG only" : "All channels"}
                                ${this._config.favorites_only ? " · Favorites" : ""}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        ${this._renderSwitch("Favorites Only", !!this._config.favorites_only, "favorites_only")}
                        ${this._renderSwitch("Only Show Channels with EPG", !!this._config.show_epg_only, "show_epg_only")}
                        ${this._renderSwitch("Show Up Next Program", this._config.show_next !== !1, "show_next")}
                        ${this._renderSwitch("Show Live Progress Bar", this._config.show_progress !== !1, "show_progress")}
                        ${this._renderSwitch("Show Channel Numbers", this._config.show_channel_number !== !1, "show_channel_number")}
                        ${this._renderSwitch("Show Search Bar", !!this._config.show_search, "show_search")}
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:play-circle-outline"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Playback Target</span>
                            <span class="panel-summary">${e}</span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Tap Action"}
                            .value=${e}
                            .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "browser", label: "Play in Browser Player" },
          { value: "cast", label: "Cast to Chromecast / Cast Device" },
          { value: "client", label: "Play on Native Jellyfin Client" }
        ]
      }
    }}
                            @value-changed=${(i) => this._updateConfig("playback_target", i.detail.value)}
                        ></ha-selector>

                        ${e === "cast" ? l`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Cast Device"}
                                    .value=${this._config.cast_device || ""}
                                    .selector=${{ entity: { domain: "media_player" } }}
                                    @value-changed=${(i) => this._updateConfig("cast_device", i.detail.value || void 0)}
                                ></ha-selector>
                            ` : p}

                        ${e === "client" ? l`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Jellyfin Client Media Player"}
                                    .value=${this._config.client_device || ""}
                                    .selector=${{
      entity: {
        filter: [{ integration: "jellyha", domain: "media_player" }]
      }
    }}
                                    @value-changed=${(i) => this._updateConfig("client_device", i.detail.value || void 0)}
                                ></ha-selector>
                            ` : p}
                    </div>
                </ha-expansion-panel>
            </div>
        `;
  }
};
pt.styles = re`
        .editor-container {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .panel-header {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .panel-header-text {
            display: flex;
            flex-direction: column;
        }
        .panel-title {
            font-weight: 600;
            font-size: 0.95rem;
        }
        .panel-summary {
            font-size: 0.78rem;
            color: var(--secondary-text-color);
        }
        .panel-body {
            display: flex;
            flex-direction: column;
            gap: 12px;
            padding: 8px 4px 4px;
        }
        .switch-row {
            display: flex;
            align-items: center;
            gap: 12px;
            cursor: pointer;
            padding: 2px 0;
        }
        .switch-label {
            font-size: 0.92rem;
            color: var(--primary-text-color);
            user-select: none;
        }
    `;
ti([
  B({ attribute: !1 })
], pt.prototype, "hass", 2);
ti([
  f()
], pt.prototype, "_config", 2);
pt = ti([
  ae("jellyha-live-tv-editor")
], pt);
var Ya = Object.defineProperty, Ka = Object.getOwnPropertyDescriptor, de = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Ka(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Ya(t, i, s), s;
};
function Xa(e, t = Date.now()) {
  if (!e?.start_date || !e?.end_date) return null;
  const i = Date.parse(e.start_date), a = Date.parse(e.end_date);
  if (!Number.isFinite(i) || !Number.isFinite(a) || a <= i)
    return null;
  const s = a - i, o = Math.max(0, Math.min(s, t - i)), r = Math.round(o / s * 100), n = Math.max(0, Math.ceil((a - t) / 6e4));
  return { percent: r, remainingMinutes: n };
}
function Ot(e, t) {
  if (!e) return "";
  const i = Date.parse(e);
  if (!Number.isFinite(i)) return "";
  try {
    return new Date(i).toLocaleTimeString(t || void 0, {
      hour: "2-digit",
      minute: "2-digit"
    });
  } catch {
    return "";
  }
}
let ie = class extends G {
  constructor() {
    super(...arguments), this._channels = [], this._loading = !1, this._error = null, this._searchQuery = "", this._nowMs = Date.now(), this._playingChannelId = null, this._entryId = null, this._fetchTimer = null, this._tickTimer = null, this._hasLoadedOnce = !1;
  }
  setConfig(e) {
    if (!e)
      throw new Error("Invalid configuration");
    const t = this._config ? `${this._config.entity}|${this._config.hours_ahead}|${this._config.favorites_only}` : "";
    this._config = {
      title: "Live TV",
      layout: "list",
      hours_ahead: 4,
      favorites_only: !1,
      show_epg_only: !1,
      show_next: !0,
      show_progress: !0,
      show_channel_number: !0,
      show_search: !1,
      max_channels: 0,
      refresh_interval: 120,
      playback_target: "browser",
      ...e
    };
    const i = `${this._config.entity}|${this._config.hours_ahead}|${this._config.favorites_only}`;
    this.hass && t !== i && this._fetchGuide(!1);
  }
  static getConfigElement() {
    return document.createElement("jellyha-live-tv-editor");
  }
  static getStubConfig(e) {
    const t = e?.states || {};
    return {
      entity: Object.keys(t).find((a) => a.startsWith("sensor.") && a.endsWith("_live_tv_channels")) || Object.keys(t).find((a) => a.startsWith("sensor.jellyha") && a.endsWith("_library")) || "",
      title: "Live TV",
      layout: "list",
      show_next: !0,
      show_progress: !0,
      playback_target: "browser"
    };
  }
  getCardSize() {
    return Math.max(3, Math.min(8, Math.ceil((this._channels.length || 4) / 2)));
  }
  connectedCallback() {
    super.connectedCallback(), this._startTimers(), this.hass && this._config && !this._hasLoadedOnce && this._fetchGuide(!1);
  }
  disconnectedCallback() {
    super.disconnectedCallback(), this._stopTimers();
  }
  updated(e) {
    e.has("hass") && this.hass && this._config && !this._hasLoadedOnce && this._fetchGuide(!1);
  }
  _startTimers() {
    this._stopTimers();
    const e = Math.max(30, this._config?.refresh_interval ?? 120) * 1e3;
    this._fetchTimer = globalThis.setInterval(() => {
      this.hass && this._config && this._fetchGuide(!1);
    }, e), this._tickTimer = globalThis.setInterval(() => {
      this._nowMs = Date.now();
    }, 3e4);
  }
  _stopTimers() {
    this._fetchTimer !== null && (globalThis.clearInterval(this._fetchTimer), this._fetchTimer = null), this._tickTimer !== null && (globalThis.clearInterval(this._tickTimer), this._tickTimer = null);
  }
  _resolveEntityId() {
    if (this._config?.entity) return this._config.entity;
    const e = this.hass?.states || {};
    return Object.keys(e).find((t) => t.startsWith("sensor.") && t.endsWith("_live_tv_channels")) || Object.keys(e).find((t) => t.startsWith("sensor.jellyha") && t.endsWith("_library"));
  }
  async _fetchGuide(e) {
    if (!(!this.hass || !this._config)) {
      this._loading = !0, this._error = null, this._hasLoadedOnce = !0;
      try {
        const t = {
          type: "jellyha/get_live_tv_guide",
          hours_ahead: this._config.hours_ahead ?? 4,
          favorites_only: !!this._config.favorites_only,
          force_refresh: e
        }, i = this._resolveEntityId();
        i && (t.entity_id = i);
        const a = await this.hass.callWS(t);
        this._channels = Array.isArray(a?.channels) ? a.channels : [], this._entryId = a?.entry_id || null, this._nowMs = Date.now();
      } catch (t) {
        this._error = t?.message || "Failed to load Live TV guide";
      } finally {
        this._loading = !1;
      }
    }
  }
  _getFilteredChannels() {
    let e = this._channels;
    this._config?.show_epg_only && (e = e.filter((a) => !!a.current_program));
    const t = this._searchQuery.trim().toLowerCase();
    t && (e = e.filter((a) => [
      a.name,
      a.number || "",
      a.current_program?.name || "",
      a.next_program?.name || ""
    ].join(" ").toLowerCase().includes(t)));
    const i = this._config?.max_channels ?? 0;
    return i > 0 && (e = e.slice(0, i)), e;
  }
  async _playChannel(e) {
    if (!this.hass || this._playingChannelId === e.id) return;
    this._playingChannelId = e.id;
    const t = this._config?.playback_target || "browser";
    try {
      t === "cast" && this._config?.cast_device ? await this.hass.callService("jellyha", "play_on_chromecast", {
        entity_id: this._config.cast_device,
        item_id: e.id,
        ...this._entryId ? { config_entry_id: this._entryId } : {}
      }) : t === "client" && this._config?.client_device ? await this.hass.callService("jellyha", "play_on_client", {
        entity_id: this._config.client_device,
        item_id: e.id,
        ...this._entryId ? { config_entry_id: this._entryId } : {}
      }) : await this._openBrowserPlayer(e);
    } catch (i) {
      console.warn("[JellyHA Live TV] Playback failed:", i);
    } finally {
      globalThis.setTimeout(() => {
        this._playingChannelId === e.id && (this._playingChannelId = null);
      }, 600);
    }
  }
  async _openBrowserPlayer(e) {
    await Zt({
      hass: this.hass,
      item: {
        id: e.id,
        name: e.current_program?.name ? `${e.name} — ${e.current_program.name}` : e.name,
        type: "TvChannel",
        poster_url: e.logo_url || ""
      },
      configEntryId: this._entryId || void 0,
      serverEntityId: this._resolveEntityId(),
      liveTvChannel: e
    });
  }
  _renderProgramBadges(e) {
    const t = [];
    return e.is_live && t.push({ label: "LIVE", cls: "badge-live" }), e.is_sports && t.push({ label: "SPORTS", cls: "badge-sports" }), e.is_movie && t.push({ label: "MOVIE", cls: "badge-movie" }), e.is_news && t.push({ label: "NEWS", cls: "badge-news" }), e.is_kids && t.push({ label: "KIDS", cls: "badge-kids" }), t.length === 0 ? p : l`
            <span class="program-badges">
                ${t.slice(0, 2).map(
      (i) => l`<span class="program-badge ${i.cls}">${i.label}</span>`
    )}
            </span>
        `;
  }
  _renderChannelLogo(e) {
    const t = (e.logo_url || "").trim(), i = Ai(t) ? t : "";
    if (i)
      return l`
                <div class="channel-logo-wrap">
                    <img class="channel-logo" src=${i} alt=${e.name} loading="lazy" />
                </div>
            `;
    const a = e.name.split(/\s+/).slice(0, 2).map((s) => s[0] || "").join("").toUpperCase();
    return l`
            <div class="channel-logo-wrap fallback">
                <span>${a || "TV"}</span>
            </div>
        `;
  }
  _renderChannelItem(e) {
    const t = this.hass?.locale?.language || this.hass?.language, i = e.current_program, a = e.next_program, s = this._config.show_progress !== !1 ? Xa(i, this._nowMs) : null, o = this._playingChannelId === e.id, r = Ot(i?.start_date, t), n = Ot(i?.end_date, t), c = Ot(a?.start_date, t);
    return l`
            <div
                class="channel-item ${i ? "has-epg" : "no-epg"} ${o ? "launching" : ""}"
                role="button"
                tabindex="0"
                @click=${() => this._playChannel(e)}
                @keydown=${(h) => {
      (h.key === "Enter" || h.key === " ") && (h.preventDefault(), this._playChannel(e));
    }}
            >
                ${this._renderChannelLogo(e)}

                <div class="channel-body">
                    <div class="channel-top">
                        ${this._config.show_channel_number !== !1 && e.number ? l`<span class="channel-num">${e.number}</span>` : p}
                        <span class="channel-name">${e.name}</span>
                        ${i ? this._renderProgramBadges(i) : p}
                    </div>

                    ${i ? l`
                            <div class="program-now">
                                <span class="program-title">${i.name}</span>
                                ${r && n ? l`<span class="program-time">${r}–${n}</span>` : p}
                            </div>
                            ${s ? l`
                                    <div class="progress-row">
                                        <div class="progress-track">
                                            <div
                                                class="progress-fill"
                                                style="width: ${s.percent}%"
                                            ></div>
                                        </div>
                                        <span class="progress-rem">${s.remainingMinutes}m left</span>
                                    </div>
                                ` : p}
                            ${this._config.show_next !== !1 && a ? l`
                                    <div class="program-next">
                                        <span class="next-label">Next${c ? ` ${c}` : ""}</span>
                                        <span class="next-title">${a.name}</span>
                                    </div>
                                ` : p}
                        ` : l`
                            <div class="program-empty">Live channel · Tap to watch</div>
                        `}
                </div>

                <div class="play-pill" aria-hidden="true">
                    <ha-icon icon=${o ? "mdi:loading" : "mdi:play"}></ha-icon>
                </div>
            </div>
        `;
  }
  render() {
    if (!this._config) return l``;
    const e = this._getFilteredChannels(), t = this._config.layout === "grid" ? "grid" : "list", i = this._channels.filter((a) => !!a.current_program).length;
    return l`
            <ha-card>
                <div class="card-header">
                    <div class="header-left">
                        <ha-icon class="header-icon" icon="mdi:television-guide"></ha-icon>
                        <span class="header-title">${this._config.title || "Live TV"}</span>
                        ${this._channels.length > 0 ? l`
                                <span class="header-pill">
                                    ${i > 0 ? `${i} EPG · ${this._channels.length} ch` : `${this._channels.length} channels`}
                                </span>
                            ` : p}
                    </div>
                    <button
                        type="button"
                        class="refresh-btn ${this._loading ? "spinning" : ""}"
                        title="Refresh TV Guide"
                        aria-label="Refresh TV Guide"
                        @click=${() => this._fetchGuide(!0)}
                    >
                        <ha-icon icon="mdi:refresh"></ha-icon>
                    </button>
                </div>

                ${this._config.show_search ? l`
                        <div class="search-bar">
                            <ha-icon icon="mdi:magnify"></ha-icon>
                            <input
                                type="text"
                                placeholder="Search channels or shows..."
                                .value=${this._searchQuery}
                                @input=${(a) => {
      this._searchQuery = a.target.value;
    }}
                            />
                            ${this._searchQuery ? l`
                                    <button
                                        type="button"
                                        class="clear-btn"
                                        aria-label="Clear search"
                                        @click=${() => {
      this._searchQuery = "";
    }}
                                    >
                                        <ha-icon icon="mdi:close"></ha-icon>
                                    </button>
                                ` : p}
                        </div>
                    ` : p}

                ${this._error ? l`<div class="state-box error">${this._error}</div>` : this._loading && this._channels.length === 0 ? l`<div class="state-box">Loading Live TV guide...</div>` : e.length === 0 ? l`<div class="state-box">No Live TV channels found.</div>` : l`
                                <div class="channels-container layout-${t}">
                                    ${e.map((a) => this._renderChannelItem(a))}
                                </div>
                            `}
            </ha-card>
        `;
  }
};
ie.styles = re`
        ha-card {
            padding: 14px 16px;
            overflow: hidden;
        }
        .card-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 12px;
        }
        .header-left {
            display: flex;
            align-items: center;
            gap: 8px;
            min-width: 0;
        }
        .header-icon {
            color: var(--primary-color, #03a9f4);
            --mdc-icon-size: 20px;
            flex-shrink: 0;
        }
        .header-title {
            font-size: 1.05rem;
            font-weight: 600;
            color: var(--primary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .header-pill {
            font-size: 0.72rem;
            font-weight: 600;
            padding: 2px 8px;
            border-radius: 999px;
            background: rgba(127, 127, 127, 0.16);
            color: var(--secondary-text-color);
            white-space: nowrap;
        }
        .refresh-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 30px;
            height: 30px;
            border: none;
            border-radius: 50%;
            background: transparent;
            color: var(--secondary-text-color);
            cursor: pointer;
            transition: background 0.15s ease, color 0.15s ease;
        }
        .refresh-btn:hover {
            background: rgba(127, 127, 127, 0.16);
            color: var(--primary-text-color);
        }
        .refresh-btn.spinning ha-icon {
            animation: spin 0.9s linear infinite;
        }
        @keyframes spin {
            to {
                transform: rotate(360deg);
            }
        }
        .search-bar {
            display: flex;
            align-items: center;
            gap: 8px;
            padding: 6px 10px;
            margin-bottom: 12px;
            border-radius: 10px;
            background: rgba(127, 127, 127, 0.12);
            color: var(--secondary-text-color);
        }
        .search-bar ha-icon {
            --mdc-icon-size: 18px;
            flex-shrink: 0;
        }
        .search-bar input {
            flex: 1;
            min-width: 0;
            border: none;
            outline: none;
            background: transparent;
            color: var(--primary-text-color);
            font: inherit;
            font-size: 0.88rem;
        }
        .clear-btn {
            display: inline-flex;
            border: none;
            background: transparent;
            color: var(--secondary-text-color);
            cursor: pointer;
            padding: 0;
        }
        .channels-container.layout-list {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }
        .channels-container.layout-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
            gap: 10px;
        }
        .channel-item {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 12px;
            border-radius: 12px;
            background: rgba(127, 127, 127, 0.08);
            border: 1px solid rgba(127, 127, 127, 0.14);
            cursor: pointer;
            transition: background 0.15s ease, border-color 0.15s ease, transform 0.12s ease;
        }
        .channel-item:hover,
        .channel-item:focus-visible {
            background: rgba(127, 127, 127, 0.15);
            border-color: var(--primary-color, #03a9f4);
            outline: none;
        }
        .channel-item:active {
            transform: scale(0.99);
        }
        .channel-logo-wrap {
            width: 44px;
            height: 44px;
            border-radius: 10px;
            background: rgba(0, 0, 0, 0.25);
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            flex-shrink: 0;
            padding: 4px;
            box-sizing: border-box;
        }
        .channel-logo-wrap.fallback {
            font-size: 0.8rem;
            font-weight: 700;
            color: var(--secondary-text-color);
        }
        .channel-logo {
            max-width: 100%;
            max-height: 100%;
            object-fit: contain;
        }
        .channel-body {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
            gap: 3px;
        }
        .channel-top {
            display: flex;
            align-items: center;
            gap: 6px;
            min-width: 0;
        }
        .channel-num {
            font-size: 0.7rem;
            font-weight: 700;
            padding: 1px 6px;
            border-radius: 6px;
            background: rgba(127, 127, 127, 0.2);
            color: var(--secondary-text-color);
            flex-shrink: 0;
        }
        .channel-name {
            font-size: 0.84rem;
            font-weight: 600;
            color: var(--secondary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-badges {
            display: inline-flex;
            gap: 4px;
            flex-shrink: 0;
        }
        .program-badge {
            font-size: 0.62rem;
            font-weight: 700;
            letter-spacing: 0.04em;
            padding: 1px 5px;
            border-radius: 4px;
            color: #fff;
        }
        .badge-live {
            background: #e53935;
        }
        .badge-sports {
            background: #2e7d32;
        }
        .badge-movie {
            background: #7b1fa2;
        }
        .badge-news {
            background: #1565c0;
        }
        .badge-kids {
            background: #ef6c00;
        }
        .program-now {
            display: flex;
            align-items: baseline;
            justify-content: space-between;
            gap: 8px;
            min-width: 0;
        }
        .program-title {
            font-size: 0.94rem;
            font-weight: 600;
            color: var(--primary-text-color);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-time {
            font-size: 0.72rem;
            color: var(--secondary-text-color);
            white-space: nowrap;
            flex-shrink: 0;
        }
        .progress-row {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-top: 2px;
        }
        .progress-track {
            flex: 1;
            height: 4px;
            border-radius: 999px;
            background: rgba(127, 127, 127, 0.24);
            overflow: hidden;
        }
        .progress-fill {
            height: 100%;
            border-radius: 999px;
            background: var(--primary-color, #03a9f4);
            transition: width 0.3s ease;
        }
        .progress-rem {
            font-size: 0.7rem;
            color: var(--secondary-text-color);
            white-space: nowrap;
        }
        .program-next {
            display: flex;
            align-items: center;
            gap: 6px;
            font-size: 0.76rem;
            color: var(--secondary-text-color);
            min-width: 0;
            margin-top: 1px;
        }
        .next-label {
            font-weight: 600;
            opacity: 0.85;
            flex-shrink: 0;
        }
        .next-title {
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .program-empty {
            font-size: 0.82rem;
            color: var(--secondary-text-color);
            opacity: 0.75;
        }
        .play-pill {
            width: 30px;
            height: 30px;
            border-radius: 50%;
            background: rgba(127, 127, 127, 0.14);
            display: flex;
            align-items: center;
            justify-content: center;
            color: var(--primary-text-color);
            flex-shrink: 0;
            transition: background 0.15s ease, color 0.15s ease;
        }
        .channel-item:hover .play-pill {
            background: var(--primary-color, #03a9f4);
            color: #fff;
        }
        .channel-item.launching .play-pill ha-icon {
            animation: spin 0.8s linear infinite;
        }
        .play-pill ha-icon {
            --mdc-icon-size: 18px;
        }
        .state-box {
            padding: 20px 12px;
            text-align: center;
            font-size: 0.9rem;
            color: var(--secondary-text-color);
        }
        .state-box.error {
            color: var(--error-color, #ef5350);
        }
    `;
de([
  B({ attribute: !1 })
], ie.prototype, "hass", 2);
de([
  f()
], ie.prototype, "_config", 2);
de([
  f()
], ie.prototype, "_channels", 2);
de([
  f()
], ie.prototype, "_loading", 2);
de([
  f()
], ie.prototype, "_error", 2);
de([
  f()
], ie.prototype, "_searchQuery", 2);
de([
  f()
], ie.prototype, "_nowMs", 2);
de([
  f()
], ie.prototype, "_playingChannelId", 2);
de([
  f()
], ie.prototype, "_entryId", 2);
ie = de([
  ae("jellyha-live-tv-card")
], ie);
typeof window < "u" && (window.customCards = window.customCards || [], window.customCards.some((e) => e.type === "jellyha-live-tv-card") || window.customCards.push({
  type: "jellyha-live-tv-card",
  name: "JellyHA Live TV Card",
  description: "Live TV channel guide with On Now, Up Next, live progress, and 1-tap playback",
  preview: !0
}));
var Za = Object.defineProperty, Qa = Object.getOwnPropertyDescriptor, ii = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? Qa(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && Za(t, i, s), s;
};
let ht = class extends G {
  setConfig(e) {
    this._config = { ...e };
  }
  _updateConfig(e, t) {
    if (!this._config) return;
    const i = { ...this._config, [e]: t };
    this._config = i, this.dispatchEvent(
      new CustomEvent("config-changed", {
        detail: { config: i },
        bubbles: !0,
        composed: !0
      })
    );
  }
  _renderSwitch(e, t, i) {
    return l`
            <label class="switch-row">
                <ha-switch
                    .checked=${t}
                    @change=${(a) => this._updateConfig(i, a.target.checked)}
                ></ha-switch>
                <span class="switch-label">${e}</span>
            </label>
        `;
  }
  render() {
    if (!this.hass || !this._config) return l``;
    const e = this._config.floating !== !1, t = this._config.position === "top" ? "top" : "bottom", i = !!this._config.show_volume, a = !!this._config.show_power_button;
    return l`
            <div class="editor-container">
                <ha-expansion-panel outlined expanded>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:dock-bottom"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Player & Position</span>
                            <span class="panel-summary">
                                ${e ? `Floating (${t})` : "Inline"} · ${this._config.entity || "Auto-detect JellyHA players"}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Media Player (Leave empty to auto-detect any active JellyHA player)"}
                            .value=${this._config.entity || ""}
                            .selector=${{
      entity: {
        filter: [{ integration: "jellyha", domain: "media_player" }]
      }
    }}
                            @value-changed=${(s) => this._updateConfig("entity", s.detail.value || void 0)}
                        ></ha-selector>

                        ${this._renderSwitch("Floating Sticky Bar (Portal Overlay)", e, "floating")}

                        ${e ? l`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Dock Position"}
                                    .value=${t}
                                    .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "bottom", label: "Bottom of Screen" },
          { value: "top", label: "Top of Screen" }
        ]
      }
    }}
                                    @value-changed=${(s) => this._updateConfig("position", s.detail.value)}
                                ></ha-selector>

                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Edge Offset (px — increase if you have a bottom navbar)"}
                                    .value=${this._config.bottom_offset ?? 16}
                                    .selector=${{
      number: {
        min: 0,
        max: 200,
        step: 2,
        unit_of_measurement: "px",
        mode: "box"
      }
    }}
                                    @value-changed=${(s) => this._updateConfig("bottom_offset", Number(s.detail.value) || 0)}
                                ></ha-selector>
                            ` : p}
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:tune"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Mini Bar & Expanded Pop-Up</span>
                            <span class="panel-summary">
                                ${this._config.tap_to_expand !== !1 ? "Tap to expand" : "Bar only"}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        ${this._renderSwitch("Tap Bar to Expand Full Now Playing Sheet", this._config.tap_to_expand !== !1, "tap_to_expand")}

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Expanded Pop-Up Style"}
                            .value=${this._config.expanded_display_mode || "card"}
                            .selector=${{
      select: {
        mode: "dropdown",
        options: [
          { value: "card", label: "Card Layout" },
          { value: "full_art", label: "Full Artwork" }
        ]
      }
    }}
                            @value-changed=${(s) => this._updateConfig("expanded_display_mode", s.detail.value)}
                        ></ha-selector>

                        ${this._renderSwitch("Show Live Progress Bar", this._config.show_progress !== !1, "show_progress")}
                        ${this._renderSwitch("Show Skip Intro / Outro Pill", this._config.show_skip_segment !== !1, "show_skip_segment")}

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Subtitle Content (Ordered — drag or select in order)"}
                            .value=${this._config.subtitle_items ?? ["series_episode", "year", "device"]}
                            .selector=${{
      select: {
        multiple: !0,
        reorder: !0,
        mode: "dropdown",
        options: [
          { value: "series_episode", label: "Series & Season/Episode (or Artist)" },
          { value: "episode_title", label: "Episode Title" },
          { value: "year", label: "Release Year" },
          { value: "rating", label: "Rating (★)" },
          { value: "genres", label: "Genres" },
          { value: "runtime", label: "Runtime" },
          { value: "user", label: "User Name" },
          { value: "device", label: "Device Name" },
          { value: "client", label: "Client App" },
          { value: "media_type", label: "Media Type (Movie / Episode)" }
        ]
      }
    }}
                            @value-changed=${(s) => this._updateConfig("subtitle_items", Array.isArray(s.detail.value) ? s.detail.value : [])}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Background Opacity (% — lower = more transparent glass)"}
                            .value=${this._config.background_opacity ?? 68}
                            .selector=${{
      number: {
        min: 10,
        max: 100,
        step: 2,
        unit_of_measurement: "%",
        mode: "slider"
      }
    }}
                            @value-changed=${(s) => this._updateConfig("background_opacity", Number(s.detail.value))}
                        ></ha-selector>

                        <ha-selector
                            .hass=${this.hass}
                            .label=${"Glass Blur (px)"}
                            .value=${this._config.backdrop_blur ?? 22}
                            .selector=${{
      number: {
        min: 0,
        max: 36,
        step: 2,
        unit_of_measurement: "px",
        mode: "slider"
      }
    }}
                            @value-changed=${(s) => this._updateConfig("backdrop_blur", Number(s.detail.value))}
                        ></ha-selector>
                    </div>
                </ha-expansion-panel>

                <ha-expansion-panel outlined>
                    <div slot="header" class="panel-header">
                        <ha-icon icon="mdi:volume-high"></ha-icon>
                        <div class="panel-header-text">
                            <span class="panel-title">Expanded Sheet: Power, Volume & Extras</span>
                            <span class="panel-summary">
                                ${i ? "Volume On" : "Volume Off"} · ${a ? "Power On" : "Power Off"}
                            </span>
                        </div>
                    </div>
                    <div class="panel-body">
                        ${this._renderSwitch("Show Volume Controls in Expanded Sheet", i, "show_volume")}

                        ${i ? l`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Volume Entity (Optional — defaults to active player)"}
                                    .value=${this._config.volume_entity || ""}
                                    .selector=${{ entity: { domain: "media_player" } }}
                                    @value-changed=${(s) => this._updateConfig("volume_entity", s.detail.value || void 0)}
                                ></ha-selector>

                                ${this._renderSwitch("Show Volume +/- Step Buttons", this._config.show_volume_step_buttons !== !1, "show_volume_step_buttons")}

                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Volume Step (%)"}
                                    .value=${this._config.volume_step ?? 5}
                                    .selector=${{
      number: {
        min: 1,
        max: 25,
        step: 1,
        unit_of_measurement: "%",
        mode: "box"
      }
    }}
                                    @value-changed=${(s) => this._updateConfig("volume_step", Number(s.detail.value) || 5)}
                                ></ha-selector>
                            ` : p}

                        ${this._renderSwitch("Show Power Button in Expanded Sheet", a, "show_power_button")}

                        ${a ? l`
                                <ha-selector
                                    .hass=${this.hass}
                                    .label=${"Power Entity (TV / Switch / Remote)"}
                                    .value=${this._config.power_entity || ""}
                                    .selector=${{
      entity: {
        domain: ["media_player", "switch", "script", "button", "scene", "input_boolean"]
      }
    }}
                                    @value-changed=${(s) => this._updateConfig("power_entity", s.detail.value || void 0)}
                                ></ha-selector>

                                ${this._renderSwitch("Stop Jellyfin Playback on Power Off", this._config.stop_on_power_off !== !1, "stop_on_power_off")}
                            ` : p}

                        ${this._renderSwitch("Show Follow-Me Transfer Button", this._config.show_transfer_button !== !1, "show_transfer_button")}
                        ${this._renderSwitch("Show Audio Track Selector", this._config.show_audio_track_selector !== !1, "show_audio_track_selector")}
                    </div>
                </ha-expansion-panel>
            </div>
        `;
  }
};
ht.styles = re`
        .editor-container {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }
        .panel-header {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .panel-header-text {
            display: flex;
            flex-direction: column;
        }
        .panel-title {
            font-weight: 600;
            font-size: 0.95rem;
        }
        .panel-summary {
            font-size: 0.78rem;
            color: var(--secondary-text-color);
        }
        .panel-body {
            display: flex;
            flex-direction: column;
            gap: 12px;
            padding: 8px 4px 4px;
        }
        .switch-row {
            display: flex;
            align-items: center;
            gap: 12px;
            cursor: pointer;
            padding: 2px 0;
        }
        .switch-label {
            font-size: 0.92rem;
            color: var(--primary-text-color);
            user-select: none;
        }
    `;
ii([
  B({ attribute: !1 })
], ht.prototype, "hass", 2);
ii([
  f()
], ht.prototype, "_config", 2);
ht = ii([
  ae("jellyha-mini-player-editor")
], ht);
var es = Object.defineProperty, ts = Object.getOwnPropertyDescriptor, we = (e, t, i, a) => {
  for (var s = a > 1 ? void 0 : a ? ts(t, i) : t, o = e.length - 1, r; o >= 0; o--)
    (r = e[o]) && (s = (a ? r(t, i, s) : r(s)) || s);
  return a && s && es(t, i, s), s;
};
function is(e, t) {
  if (!e?.states || !t) return null;
  let i = [];
  Array.isArray(t.entities) && t.entities.length > 0 ? i = t.entities.filter(Boolean) : t.entity ? i = [t.entity] : i = Object.keys(e.states).filter(
    (s) => s.startsWith("media_player.jellyha_") && !s.includes("_library_browser") && !s.endsWith("_browser")
  ).sort();
  let a = null;
  for (const s of i) {
    const o = e.states[s];
    if (o) {
      if (o.state === "playing") return o;
      o.state === "paused" && !a && (a = o);
    }
  }
  return a;
}
function as(e) {
  if (!e?.attributes) return 0;
  const t = e.attributes;
  if (typeof t.progress_percent == "number" && Number.isFinite(t.progress_percent))
    return Math.max(0, Math.min(100, Math.round(t.progress_percent)));
  const i = Number(t.media_position), a = Number(t.media_duration);
  return Number.isFinite(i) && Number.isFinite(a) && a > 0 ? Math.max(0, Math.min(100, Math.round(i / a * 100))) : 0;
}
let le = class extends G {
  constructor() {
    super(...arguments), this.preview = !1, this._expanded = !1, this._expandedEntityId = null, this._dominantColor = null, this._longPressProgress = 0, this._portalContainer = null, this._expandedCardEl = null, this._cachedColorArtwork = null, this._longPressRaf = null, this._longPressStartMs = 0, this._longPressConsumed = !1, this._longPressEntity = null, this._handleKeyDown = (e) => {
      e.key === "Escape" && this._expanded && (this._closeExpanded(), e.stopPropagation());
    }, this._cancelLongPress = () => {
      this._longPressRaf !== null && (cancelAnimationFrame(this._longPressRaf), this._longPressRaf = null), this._longPressEntity = null, this._longPressProgress !== 0 && (this._longPressProgress = 0, this._syncPortal());
    }, this._closeExpanded = () => {
      this._expanded = !1, this._expandedCardEl = null, this._syncPortal();
    };
  }
  setConfig(e) {
    if (!e)
      throw new Error("Invalid configuration");
    this._config = {
      floating: !0,
      position: "bottom",
      bottom_offset: 16,
      hide_when_idle: !0,
      show_progress: !0,
      show_stop_button: !0,
      show_skip_segment: !0,
      show_device_name: !0,
      subtitle_items: ["series_episode", "year", "device"],
      tap_to_expand: !0,
      expanded_display_mode: "card",
      poster_accent_glow: !0,
      background_opacity: 68,
      backdrop_blur: 22,
      ...e
    };
  }
  static getConfigElement() {
    return document.createElement("jellyha-mini-player-editor");
  }
  static getStubConfig(e) {
    const t = e?.states || {};
    return {
      entity: Object.keys(t).find(
        (a) => a.startsWith("media_player.jellyha_") && !a.includes("_library_browser") && !a.endsWith("_browser")
      ) || "",
      floating: !0,
      position: "bottom",
      bottom_offset: 16,
      hide_when_idle: !0,
      show_progress: !0,
      show_stop_button: !0,
      show_skip_segment: !0,
      tap_to_expand: !0
    };
  }
  getCardSize() {
    return this._config?.floating !== !1 ? 0 : 1;
  }
  connectedCallback() {
    super.connectedCallback(), typeof globalThis.addEventListener == "function" && globalThis.addEventListener("keydown", this._handleKeyDown), this._syncPortal();
  }
  disconnectedCallback() {
    super.disconnectedCallback(), typeof globalThis.removeEventListener == "function" && globalThis.removeEventListener("keydown", this._handleKeyDown), this._cancelLongPress(), this._expanded = !1, this._destroyPortal();
  }
  updated() {
    const e = this._getActivePlayer(), t = e ? this._getMediaArtwork(e) : "";
    if (t && t !== this._cachedColorArtwork) {
      this._cachedColorArtwork = t;
      const i = F(t, 80), a = Gt(i, (s) => {
        this._cachedColorArtwork === t && s && s !== this._dominantColor && (this._dominantColor = s, this._syncPortal());
      });
      a && a !== this._dominantColor && (this._dominantColor = a);
    } else !t && this._cachedColorArtwork && (this._cachedColorArtwork = null, this._dominantColor = null);
    this._syncPortal();
  }
  _isEditMode() {
    return !!(this.preview || typeof window < "u" && window.location?.search?.includes("edit=1"));
  }
  _ensurePortal() {
    typeof document > "u" || this._portalContainer || (this._portalContainer = document.createElement("div"), this._portalContainer.className = "jellyha-mini-player-portal", document.body.appendChild(this._portalContainer));
  }
  _destroyPortal() {
    this._expandedCardEl = null, this._portalContainer && (Ie(l``, this._portalContainer), this._portalContainer.remove(), this._portalContainer = null);
  }
  _getActivePlayer() {
    return is(this.hass, this._config);
  }
  _getMediaArtwork(e) {
    const t = e.attributes, i = String(t.image_url || t.entity_picture || t.backdrop_url || "").trim();
    return Ai(i) ? i : "";
  }
  _getAccentRgb(e) {
    const t = e.attributes?.poster_dominant_rgb;
    if (Array.isArray(t) && t.length === 3) {
      const [i, a, s] = t.map((o) => Math.max(0, Math.min(255, Number(o) || 0)));
      return `${i}, ${a}, ${s}`;
    }
    return null;
  }
  _getSubtitle(e) {
    const t = e.attributes, i = Array.isArray(this._config?.subtitle_items) ? this._config.subtitle_items : ["series_episode", "year", "device"], a = [];
    for (const s of i)
      switch (s) {
        case "series_episode": {
          const o = t.series_title || t.media_series_title, r = t.season ?? t.media_season, n = t.episode ?? t.media_episode;
          o && r != null && n != null ? a.push(`${o} · S${String(r).padStart(2, "0")}E${String(n).padStart(2, "0")}`) : r != null && n != null ? a.push(`S${String(r).padStart(2, "0")}E${String(n).padStart(2, "0")}`) : o ? a.push(String(o)) : (t.artist_name || t.media_artist) && a.push(String(t.artist_name || t.media_artist));
          break;
        }
        case "episode_title": {
          const o = t.episode_title || (t.series_title ? t.title : null);
          o && a.push(String(o));
          break;
        }
        case "year": {
          t.year && a.push(String(t.year));
          break;
        }
        case "rating": {
          const o = t.community_rating ?? t.rating;
          o != null && Number.isFinite(Number(o)) && Number(o) > 0 && a.push(`★ ${Number(o).toFixed(1)}`);
          break;
        }
        case "genres": {
          Array.isArray(t.genres) && t.genres.length > 0 && a.push(t.genres.slice(0, 2).join(", "));
          break;
        }
        case "runtime": {
          const o = Number(t.runtime_minutes) || (Number(t.media_duration) > 0 ? Math.round(Number(t.media_duration) / 60) : 0);
          o > 0 && a.push(xe(o));
          break;
        }
        case "user": {
          t.user_name && a.push(String(t.user_name));
          break;
        }
        case "device": {
          this._config?.show_device_name !== !1 && t.device_name && a.push(String(t.device_name));
          break;
        }
        case "client": {
          t.client && a.push(String(t.client));
          break;
        }
        case "media_type": {
          t.media_type && a.push(String(t.media_type));
          break;
        }
      }
    return a.join(" · ") || (e.state === "paused" ? "Paused" : "Playing");
  }
  async _togglePlayPause(e, t) {
    if (e.stopPropagation(), this._longPressConsumed) {
      this._longPressConsumed = !1;
      return;
    }
    if (!this.hass) return;
    const i = t.state === "paused" ? "media_play" : "media_pause";
    await this.hass.callService("media_player", i, {
      entity_id: t.entity_id
    });
  }
  _startLongPress(e, t) {
    e.stopPropagation(), this._cancelLongPress(), this._longPressConsumed = !1, this._longPressEntity = t, this._longPressStartMs = performance.now();
    const i = 900, a = (s) => {
      const o = s - this._longPressStartMs, r = Math.min(1, o / i);
      if (this._longPressProgress = r, this._syncPortal(), r >= 1) {
        this._longPressConsumed = !0;
        const n = this._longPressEntity;
        this._cancelLongPress(), n && this._stopPlayback(e, n);
        return;
      }
      this._longPressRaf = requestAnimationFrame(a);
    };
    this._longPressRaf = requestAnimationFrame(a);
  }
  async _stopPlayback(e, t) {
    e.stopPropagation(), this.hass && await this.hass.callService("media_player", "media_stop", {
      entity_id: t.entity_id
    });
  }
  async _skipSegment(e, t) {
    e.stopPropagation(), this.hass && await this.hass.callService("jellyha", "skip_segment", {
      entity_id: t.entity_id
    });
  }
  _openExpanded(e) {
    this._config?.tap_to_expand !== !1 && (this._expandedEntityId = e.entity_id, this._expanded = !0, this._syncPortal());
  }
  _renderBarMarkup(e, t) {
    const i = e.attributes, a = String(i.title || i.media_title || i.friendly_name || "Playing"), s = this._getSubtitle(e), o = this._getMediaArtwork(e), r = e.state === "paused", n = this._config?.show_progress !== !1 ? as(e) : null, c = this._config?.show_skip_segment !== !1 ? i.media_segment_type : null, h = this._getAccentRgb(e), u = this._dominantColor || (h ? `rgb(${h})` : "var(--primary-color, #03a9f4)"), _ = h ? `--mini-accent: ${h}; --mini-progress-color: ${u};` : `--mini-accent: 3, 169, 244; --mini-progress-color: ${u};`, m = this._config?.position === "top" ? "top" : "bottom", g = Math.max(0, Number(this._config?.bottom_offset ?? 16)), b = Math.max(0, Math.min(100, Number(this._config?.background_opacity ?? 68))) / 100, y = Math.max(0, Math.min(36, Number(this._config?.backdrop_blur ?? 22)));
    return l`
            <div
                class="mini-bar ${t ? `floating pos-${m}` : "inline"} ${r ? "is-paused" : "is-playing"}"
                style="${_} --mini-bg-alpha: ${b.toFixed(2)}; --mini-blur: ${y}px; ${t ? `--mini-offset: ${g}px;` : ""}"
                role="button"
                tabindex="0"
                @click=${() => this._openExpanded(e)}
                @keydown=${(v) => {
      (v.key === "Enter" || v.key === " ") && (v.preventDefault(), this._openExpanded(e));
    }}
            >
                <div class="mini-thumb-wrap">
                    ${o ? l`<img class="mini-thumb" src=${o} alt=${a} />` : l`<ha-icon icon="mdi:movie-play-outline"></ha-icon>`}
                    ${r ? p : l`
                            <span class="mini-eq" aria-hidden="true">
                                <i></i><i></i><i></i>
                            </span>
                        `}
                </div>

                <div class="mini-meta">
                    <div class="mini-title">${a}</div>
                    <div class="mini-subtitle">${s}</div>
                </div>

                <div class="mini-actions">
                    ${c ? l`
                            <button
                                type="button"
                                class="mini-skip-pill"
                                title="Skip ${c}"
                                @click=${(v) => this._skipSegment(v, e)}
                            >
                                <ha-icon icon="mdi:skip-forward"></ha-icon>
                                <span>Skip ${c}</span>
                            </button>
                        ` : p}

                    <div class="mini-play-wrap">
                        <button
                            type="button"
                            class="mini-btn"
                            aria-label=${r ? "Play (Hold to Stop)" : "Pause (Hold to Stop)"}
                            title=${r ? "Play (Hold to Stop)" : "Pause (Hold to Stop)"}
                            @pointerdown=${(v) => this._startLongPress(v, e)}
                            @pointerup=${this._cancelLongPress}
                            @pointerleave=${this._cancelLongPress}
                            @pointercancel=${this._cancelLongPress}
                            @contextmenu=${(v) => v.preventDefault()}
                            @click=${(v) => this._togglePlayPause(v, e)}
                        >
                            <ha-icon icon=${r ? "mdi:play" : "mdi:pause"}></ha-icon>
                        </button>
                        ${this._longPressProgress > 0 ? l`
                                <svg class="mini-stop-ring" viewBox="0 0 40 40" aria-hidden="true">
                                    <circle
                                        cx="20"
                                        cy="20"
                                        r="18"
                                        stroke="#ef4444"
                                        stroke-width="3"
                                        fill="none"
                                        stroke-dasharray="113.1"
                                        stroke-dashoffset=${(113.1 * (1 - this._longPressProgress)).toFixed(1)}
                                        stroke-linecap="round"
                                        transform="rotate(-90 20 20)"
                                    />
                                </svg>
                            ` : p}
                    </div>

                    ${this._config?.tap_to_expand !== !1 ? l`
                            <span class="mini-expand-hint" aria-hidden="true">
                                <ha-icon icon="mdi:chevron-up"></ha-icon>
                            </span>
                        ` : p}
                </div>

                ${n !== null ? l`
                        <div class="mini-progress-track">
                            <div class="mini-progress-fill" style="width: ${n}%"></div>
                        </div>
                    ` : p}
            </div>
        `;
  }
  _getPortalStyles() {
    return l`
            <style>
                .mini-bar.floating {
                    position: fixed;
                    left: 50%;
                    transform: translateX(-50%);
                    z-index: 998;
                    width: min(560px, calc(100vw - 24px));
                    display: flex;
                    align-items: center;
                    gap: 12px;
                    padding: 10px 14px 16px;
                    box-sizing: border-box;
                    border-radius: var(--ha-card-border-radius, 12px);
                    background:
                        radial-gradient(ellipse 65% 120% at 8% 50%, rgba(var(--mini-accent, 3, 169, 244), 0.28), transparent 65%),
                        linear-gradient(180deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0) 48%),
                        rgba(16, 19, 28, var(--mini-bg-alpha, 0.68));
                    backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
                    -webkit-backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
                    border: 1px solid rgba(255, 255, 255, 0.16);
                    box-shadow:
                        inset 0 1px 0 rgba(255, 255, 255, 0.22),
                        0 16px 40px rgba(0, 0, 0, 0.45),
                        0 4px 16px rgba(var(--mini-accent, 3, 169, 244), 0.14);
                    color: #ffffff;
                    cursor: pointer;
                    overflow: hidden;
                    animation: jellyhaMiniSlideIn 0.28s cubic-bezier(0.16, 1, 0.3, 1);
                    transition: transform 0.18s ease, box-shadow 0.2s ease, border-color 0.2s ease;
                    font-family: var(--paper-font-body1_-_font-family, Roboto, sans-serif);
                }
                .mini-bar.floating:hover {
                    border-color: rgba(255, 255, 255, 0.26);
                    box-shadow:
                        inset 0 1px 0 rgba(255, 255, 255, 0.28),
                        0 20px 46px rgba(0, 0, 0, 0.52),
                        0 6px 22px rgba(var(--mini-accent, 3, 169, 244), 0.22);
                }
                .mini-bar.floating.pos-bottom {
                    bottom: calc(var(--mini-offset, 16px) + env(safe-area-inset-bottom, 0px));
                }
                .mini-bar.floating.pos-top {
                    top: calc(var(--header-height, 56px) + var(--mini-offset, 16px) + env(safe-area-inset-top, 0px));
                    animation-name: jellyhaMiniSlideInTop;
                }
                @keyframes jellyhaMiniSlideIn {
                    from { opacity: 0; transform: translate(-50%, 18px) scale(0.97); }
                    to { opacity: 1; transform: translate(-50%, 0) scale(1); }
                }
                @keyframes jellyhaMiniSlideInTop {
                    from { opacity: 0; transform: translate(-50%, -16px) scale(0.97); }
                    to { opacity: 1; transform: translate(-50%, 0) scale(1); }
                }
                .mini-progress-track {
                    position: absolute;
                    bottom: 6px;
                    left: 14px;
                    right: 14px;
                    height: 3.5px;
                    border-radius: 999px;
                    background: rgba(255, 255, 255, 0.14);
                    overflow: hidden;
                }
                .mini-progress-fill {
                    height: 100%;
                    border-radius: 999px;
                    background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
                    transition: width 0.35s ease, background 0.3s ease;
                }
                .mini-thumb-wrap {
                    position: relative;
                    width: 44px;
                    height: 44px;
                    border-radius: 8px;
                    overflow: hidden;
                    background: rgba(255, 255, 255, 0.1);
                    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35), inset 0 0 0 1px rgba(255, 255, 255, 0.14);
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    flex-shrink: 0;
                    color: rgba(255, 255, 255, 0.72);
                }
                .mini-thumb {
                    width: 100%;
                    height: 100%;
                    object-fit: cover;
                }
                .mini-eq {
                    position: absolute;
                    right: 4px;
                    bottom: 4px;
                    display: inline-flex;
                    align-items: flex-end;
                    gap: 1.5px;
                    height: 10px;
                    padding: 2px 3px;
                    border-radius: 4px;
                    background: rgba(12, 14, 20, 0.65);
                    backdrop-filter: blur(4px);
                }
                .mini-eq i {
                    display: block;
                    width: 2px;
                    border-radius: 1px;
                    background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
                    animation: jellyhaEqBounce 0.9s ease-in-out infinite alternate;
                }
                .mini-eq i:nth-child(1) { height: 4px; animation-delay: 0s; }
                .mini-eq i:nth-child(2) { height: 8px; animation-delay: 0.25s; }
                .mini-eq i:nth-child(3) { height: 5px; animation-delay: 0.5s; }
                @keyframes jellyhaEqBounce {
                    from { transform: scaleY(0.35); }
                    to { transform: scaleY(1); }
                }
                .mini-meta {
                    flex: 1;
                    min-width: 0;
                    display: flex;
                    flex-direction: column;
                    gap: 2px;
                }
                .mini-title {
                    font-size: 0.92rem;
                    font-weight: 600;
                    letter-spacing: -0.01em;
                    color: #ffffff;
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .mini-subtitle {
                    font-size: 0.75rem;
                    color: rgba(255, 255, 255, 0.72);
                    white-space: nowrap;
                    overflow: hidden;
                    text-overflow: ellipsis;
                }
                .mini-actions {
                    display: flex;
                    align-items: center;
                    gap: 7px;
                    flex-shrink: 0;
                }
                .mini-play-wrap {
                    position: relative;
                    display: inline-flex;
                    align-items: center;
                    justify-content: center;
                }
                .mini-stop-ring {
                    position: absolute;
                    inset: -3px;
                    width: 40px;
                    height: 40px;
                    pointer-events: none;
                }
                .mini-btn {
                    display: inline-flex;
                    align-items: center;
                    justify-content: center;
                    width: 34px;
                    height: 34px;
                    border-radius: 50%;
                    border: 1px solid rgba(255, 255, 255, 0.14);
                    background: rgba(255, 255, 255, 0.1);
                    color: #ffffff;
                    cursor: pointer;
                    touch-action: none;
                    user-select: none;
                    -webkit-user-select: none;
                    transition: background 0.15s ease, transform 0.12s ease, border-color 0.15s ease;
                }
                .mini-btn:hover {
                    background: rgba(255, 255, 255, 0.2);
                    border-color: rgba(255, 255, 255, 0.24);
                    transform: translateY(-1px);
                }
                .mini-btn:active {
                    transform: scale(0.92);
                }
                .mini-btn ha-icon {
                    --mdc-icon-size: 19px;
                }
                .mini-skip-pill {
                    display: inline-flex;
                    align-items: center;
                    gap: 4px;
                    height: 30px;
                    padding: 0 10px;
                    border-radius: 999px;
                    border: 1px solid rgba(255, 255, 255, 0.24);
                    background: rgba(255, 255, 255, 0.14);
                    backdrop-filter: blur(8px);
                    color: #ffffff;
                    font-size: 0.72rem;
                    font-weight: 600;
                    cursor: pointer;
                    white-space: nowrap;
                    transition: background 0.15s ease;
                }
                .mini-skip-pill:hover {
                    background: rgba(255, 255, 255, 0.24);
                }
                .mini-skip-pill ha-icon {
                    --mdc-icon-size: 15px;
                }
                .mini-expand-hint {
                    display: inline-flex;
                    color: rgba(255, 255, 255, 0.5);
                }
                .mini-expand-hint ha-icon {
                    --mdc-icon-size: 18px;
                }
                .mini-sheet-scrim {
                    position: fixed;
                    inset: 0;
                    z-index: 1001;
                    background: ${Yt};
                    backdrop-filter: ${Ve};
                    -webkit-backdrop-filter: ${Ve};
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    padding: 16px;
                    box-sizing: border-box;
                }
                .mini-sheet-wrap {
                    position: relative;
                    width: min(560px, 95vw);
                    max-height: 90vh;
                    overflow-y: auto;
                    border-radius: var(--ha-card-border-radius, 12px);
                    background: #14161f;
                    border: ${Kt};
                    box-shadow: ${Xt};
                }
            </style>
        `;
  }
  _syncPortal() {
    if (typeof document > "u" || !this._config) return;
    const e = this._getActivePlayer(), i = this._config.floating !== !1 && !!e && !this._expanded && !this._isEditMode(), a = this._expanded && !!(this._expandedEntityId || e);
    if (!i && !a) {
      this._portalContainer && Ie(l``, this._portalContainer);
      return;
    }
    if (this._ensurePortal(), !this._portalContainer) return;
    const s = this._expandedEntityId || e?.entity_id || "", o = l`
            ${this._getPortalStyles()}
            ${i && e ? this._renderBarMarkup(e, !0) : p}
            ${a && s ? l`
                    <div class="mini-sheet-scrim" @click=${this._closeExpanded}>
                        <div class="mini-sheet-wrap" @click=${(r) => r.stopPropagation()}>
                            <div class="mini-sheet-card-host"></div>
                        </div>
                    </div>
                ` : p}
        `;
    if (Ie(o, this._portalContainer), a && s) {
      const r = this._portalContainer.querySelector(".mini-sheet-card-host");
      if (r)
        if (!this._expandedCardEl || this._expandedCardEl.dataset?.entity !== s) {
          r.innerHTML = "";
          const n = document.createElement("jellyha-now-playing-card");
          n.dataset.entity = s, typeof n.setConfig == "function" && n.setConfig({
            type: "custom:jellyha-now-playing-card",
            entity: s,
            show_background: !0,
            show_controls: !0,
            playing_display_mode: this._config.expanded_display_mode || "card",
            show_volume: this._config.show_volume ?? !1,
            ...this._config.volume_entity ? { volume_entity: this._config.volume_entity } : {},
            show_volume_step_buttons: this._config.show_volume_step_buttons ?? !0,
            volume_step: this._config.volume_step ?? 5,
            show_power_button: this._config.show_power_button ?? !1,
            ...this._config.power_entity ? { power_entity: this._config.power_entity } : {},
            stop_on_power_off: this._config.stop_on_power_off ?? !0,
            show_transfer_button: this._config.show_transfer_button ?? !0,
            show_audio_track_selector: this._config.show_audio_track_selector ?? !0,
            show_skip_segment: this._config.show_skip_segment ?? !0,
            show_roulette: !1
          }), n.hass = this.hass, r.appendChild(n), this._expandedCardEl = n;
        } else
          this._expandedCardEl.hass = this.hass;
    }
  }
  render() {
    if (!this._config) return p;
    const e = this._getActivePlayer(), t = this._config.floating !== !1;
    if (this.preview) {
      const i = e || {
        entity_id: this._config.entity || "media_player.jellyha_preview",
        state: "playing",
        attributes: {
          title: "Dune: Part Two",
          year: 2024,
          device_name: "Living Room TV",
          progress_percent: 42,
          poster_dominant_rgb: [218, 134, 68]
        }
      };
      return l`
                <ha-card class="inline-host">
                    ${this._renderBarMarkup(i, !1)}
                </ha-card>
            `;
    }
    return t ? this._isEditMode() ? l`
                    <ha-card class="edit-placeholder">
                        <ha-icon icon="mdi:dock-bottom"></ha-icon>
                        <div class="edit-text">
                            <strong>JellyHA Floating Mini-Player</strong>
                            <span>
                                ${e ? `Active: ${e.attributes?.title || e.entity_id}` : `Docked ${this._config.position || "bottom"} · Appears automatically while playing`}
                            </span>
                        </div>
                    </ha-card>
                ` : p : e ? l`
            <ha-card class="inline-host">
                ${this._renderBarMarkup(e, !1)}
            </ha-card>
        ` : this._isEditMode() ? l`
                <ha-card class="edit-placeholder">
                    <ha-icon icon="mdi:television-play"></ha-icon>
                    <div class="edit-text">
                        <strong>JellyHA Mini-Player</strong>
                        <span>Hidden while idle · Appears automatically when playback starts</span>
                    </div>
                </ha-card>
            ` : p;
  }
};
le.styles = re`
        :host {
            display: block;
        }
        ha-card.edit-placeholder {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px 14px;
            color: var(--primary-text-color);
        }
        ha-card.edit-placeholder ha-icon {
            color: var(--primary-color, #03a9f4);
            --mdc-icon-size: 22px;
            flex-shrink: 0;
        }
        .edit-text {
            display: flex;
            flex-direction: column;
            gap: 2px;
            min-width: 0;
        }
        .edit-text strong {
            font-size: 0.9rem;
        }
        .edit-text span {
            font-size: 0.78rem;
            color: var(--secondary-text-color);
        }
        ha-card.inline-host {
            overflow: hidden;
            padding: 0;
            background: transparent;
            border: none;
            box-shadow: none;
        }
        .mini-bar.inline {
            position: relative;
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 10px 14px 16px;
            border-radius: var(--ha-card-border-radius, 12px);
            background:
                radial-gradient(ellipse 65% 120% at 8% 50%, rgba(var(--mini-accent, 3, 169, 244), 0.24), transparent 65%),
                linear-gradient(180deg, rgba(255, 255, 255, 0.06) 0%, rgba(255, 255, 255, 0) 48%),
                rgba(16, 19, 28, var(--mini-bg-alpha, 0.68));
            backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
            -webkit-backdrop-filter: blur(var(--mini-blur, 22px)) saturate(180%);
            border: 1px solid rgba(255, 255, 255, 0.15);
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.18);
            color: #ffffff;
            cursor: pointer;
            overflow: hidden;
        }
        .mini-progress-track {
            position: absolute;
            bottom: 6px;
            left: 14px;
            right: 14px;
            height: 3.5px;
            border-radius: 999px;
            background: rgba(255, 255, 255, 0.14);
            overflow: hidden;
        }
        .mini-progress-fill {
            height: 100%;
            border-radius: 999px;
            background: var(--mini-progress-color, rgb(var(--mini-accent, 3, 169, 244)));
            transition: width 0.35s ease, background 0.3s ease;
        }
        .mini-thumb-wrap {
            position: relative;
            width: 44px;
            height: 44px;
            border-radius: 8px;
            overflow: hidden;
            background: rgba(255, 255, 255, 0.1);
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        .mini-thumb {
            width: 100%;
            height: 100%;
            object-fit: cover;
        }
        .mini-eq {
            position: absolute;
            right: 4px;
            bottom: 4px;
            display: inline-flex;
            align-items: flex-end;
            gap: 1.5px;
            height: 10px;
            padding: 2px 3px;
            border-radius: 4px;
            background: rgba(12, 14, 20, 0.65);
        }
        .mini-eq i {
            display: block;
            width: 2px;
            border-radius: 1px;
            background: rgb(var(--mini-accent, 3, 169, 244));
            animation: jellyhaEqBounce 0.9s ease-in-out infinite alternate;
        }
        .mini-eq i:nth-child(1) { height: 4px; animation-delay: 0s; }
        .mini-eq i:nth-child(2) { height: 8px; animation-delay: 0.25s; }
        .mini-eq i:nth-child(3) { height: 5px; animation-delay: 0.5s; }
        @keyframes jellyhaEqBounce {
            from { transform: scaleY(0.35); }
            to { transform: scaleY(1); }
        }
        .mini-meta {
            flex: 1;
            min-width: 0;
            display: flex;
            flex-direction: column;
            gap: 2px;
        }
        .mini-title {
            font-size: 0.92rem;
            font-weight: 600;
            letter-spacing: -0.01em;
            color: #ffffff;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .mini-subtitle {
            font-size: 0.75rem;
            color: rgba(255, 255, 255, 0.72);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .mini-actions {
            display: flex;
            align-items: center;
            gap: 7px;
            flex-shrink: 0;
        }
        .mini-play-wrap {
            position: relative;
            display: inline-flex;
            align-items: center;
            justify-content: center;
        }
        .mini-stop-ring {
            position: absolute;
            inset: -3px;
            width: 40px;
            height: 40px;
            pointer-events: none;
        }
        .mini-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            width: 34px;
            height: 34px;
            border-radius: 50%;
            border: 1px solid rgba(255, 255, 255, 0.14);
            background: rgba(255, 255, 255, 0.1);
            color: #ffffff;
            cursor: pointer;
            touch-action: none;
            user-select: none;
            -webkit-user-select: none;
        }
        .mini-skip-pill {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            height: 30px;
            padding: 0 10px;
            border-radius: 999px;
            border: 1px solid rgba(255, 255, 255, 0.24);
            background: rgba(255, 255, 255, 0.14);
            color: #ffffff;
            font-size: 0.72rem;
            font-weight: 600;
            cursor: pointer;
        }
        .mini-expand-hint {
            display: inline-flex;
            color: rgba(255, 255, 255, 0.55);
        }
    `;
we([
  B({ attribute: !1 })
], le.prototype, "hass", 2);
we([
  B({ type: Boolean })
], le.prototype, "preview", 2);
we([
  f()
], le.prototype, "_config", 2);
we([
  f()
], le.prototype, "_expanded", 2);
we([
  f()
], le.prototype, "_expandedEntityId", 2);
we([
  f()
], le.prototype, "_dominantColor", 2);
we([
  f()
], le.prototype, "_longPressProgress", 2);
le = we([
  ae("jellyha-mini-player-card")
], le);
typeof window < "u" && (window.customCards = window.customCards || [], window.customCards.some((e) => e.type === "jellyha-mini-player-card") || window.customCards.push({
  type: "jellyha-mini-player-card",
  name: "JellyHA Floating Mini-Player",
  description: "Compact 1-row floating playback bar that appears while playing and expands on tap",
  preview: !0
}));
function Be(e) {
  const t = e.shadowRoot;
  if (!t) return;
  const i = t.querySelector(".progress-slider");
  if (!i) return;
  if ((i.hasAttribute("disabled") || i.disabled) && (i.removeAttribute("disabled"), i.disabled = !1), i.style.pointerEvents = "auto", i.style.cursor = "pointer", i.shadowRoot) {
    i.shadowRoot.querySelectorAll("[disabled]").forEach((r) => {
      r.removeAttribute("disabled"), r.disabled = !1;
    });
    const o = i.shadowRoot.querySelector("#slider");
    o && o.classList.contains("disabled") && o.classList.remove("disabled");
  }
  const a = e._browserPlayer?.player;
  if (a && Number.isFinite(a.duration) && a.duration > 0 && (i.max = a.duration), e._browserPlayer) {
    const s = e._browserPlayer.constructor;
    s && !s.prototype.seek && (s.prototype.seek = function(o) {
      this.player && (this.player.currentTime = o);
    });
  }
  if (!i._jellyhaObserver) {
    const s = new MutationObserver((o) => {
      for (const r of o)
        if (r.type === "attributes" && r.attributeName === "disabled" && (i.hasAttribute("disabled") && (i.removeAttribute("disabled"), i.disabled = !1), i.shadowRoot)) {
          const n = i.shadowRoot.querySelector("#slider");
          n && n.classList.contains("disabled") && n.classList.remove("disabled");
        }
    });
    s.observe(i, { attributes: !0, attributeFilter: ["disabled"] }), i._jellyhaObserver = s;
  }
  if (!i._jellyhaEventsAttached) {
    i._jellyhaEventsAttached = !0;
    let s = !1;
    i._isJellyHaDragging = () => s;
    const o = () => {
      s = !0;
    }, r = (n) => {
      if (!s) return;
      s = !1;
      const c = Number(n.detail?.value ?? i.value ?? n.target?.value);
      Number.isFinite(c) && e._browserPlayer?.player && (e._browserPlayer.player.currentTime = c);
    };
    i.addEventListener("pointerdown", o, { passive: !0 }), i.addEventListener("touchstart", o, { passive: !0 }), i.addEventListener("mousedown", o, { passive: !0 }), i.addEventListener("pointerup", r, { passive: !0 }), i.addEventListener("touchend", r, { passive: !0 }), i.addEventListener("mouseup", r, { passive: !0 }), i.addEventListener("change", (n) => {
      const c = Number(n.detail?.value ?? i.value ?? n.target?.value);
      Number.isFinite(c) && e._browserPlayer?.player && (e._browserPlayer.player.currentTime = c);
    }), i.addEventListener("click", (n) => {
      queueMicrotask(() => {
        const c = Number(i.value ?? n.detail?.value ?? n.target?.value);
        Number.isFinite(c) && e._browserPlayer?.player && (e._browserPlayer.player.currentTime = c);
      });
    }), i.addEventListener("input", (n) => {
      const c = Number(n.detail?.value ?? i.value ?? n.target?.value);
      if (Number.isFinite(c)) {
        const h = e.shadowRoot?.querySelector("#CurrentProgress");
        if (h) {
          const u = Math.floor(c / 60), _ = Math.floor(c % 60);
          h.textContent = `${u}:${_ < 10 ? "0" : ""}${_}`;
        }
      }
    });
  }
}
function Ct(e) {
  if (!e || e._jellyhaSeekPatched) return;
  e._jellyhaSeekPatched = !0;
  const t = e.prototype._handleMediaSeekChanged;
  e.prototype._handleMediaSeekChanged = function(n) {
    if (this.entityId === "browser" && this._browserPlayer?.player) {
      const c = Number(n.detail?.value ?? n.target?.value);
      if (Number.isFinite(c) && (this._browserPlayer.player.currentTime = c, this._currentProgress)) {
        const h = Math.floor(c / 60), u = Math.floor(c % 60);
        this._currentProgress.textContent = `${h}:${u < 10 ? "0" : ""}${u}`;
      }
      return;
    }
    t && t.call(this, n);
  };
  const i = Object.getOwnPropertyDescriptor(e.prototype, "_stateObj");
  if (i && i.get) {
    const n = i.get;
    Object.defineProperty(e.prototype, "_stateObj", {
      get() {
        const c = n.call(this);
        return this.entityId === "browser" && c && (c.attributes || (c.attributes = {}), c.attributes.supported_features = (c.attributes.supported_features || 0) | 2), c;
      },
      configurable: !0,
      enumerable: !0
    });
  }
  const a = e.prototype._updateProgressBar;
  e.prototype._updateProgressBar = function() {
    const n = this._progressBar;
    n?._isJellyHaDragging && n._isJellyHaDragging() || (a && a.call(this), this.entityId === "browser" && Be(this));
  };
  const s = e.prototype.updated;
  e.prototype.updated = function(n) {
    s && s.call(this, n), this.entityId === "browser" && Be(this);
  };
  const o = e.prototype.render;
  o && (e.prototype.render = function() {
    const n = o.call(this);
    return this.entityId === "browser" && (queueMicrotask(() => Be(this)), requestAnimationFrame(() => Be(this))), n;
  });
  const r = Object.getOwnPropertyDescriptor(e.prototype, "_progressBar");
  if (r && r.get) {
    const n = r.get;
    Object.defineProperty(e.prototype, "_progressBar", {
      get() {
        const c = n.call(this);
        return this.entityId === "browser" && c && Be(this), c;
      },
      configurable: !0,
      enumerable: !0
    });
  }
  console.info("JellyHA: Successfully installed ha-bar-media-player seek polyfill.");
}
const wi = customElements.get("ha-bar-media-player");
if (wi)
  Ct(wi);
else if (typeof customElements.whenDefined == "function" && customElements.whenDefined("ha-bar-media-player").then(() => {
  const e = customElements.get("ha-bar-media-player");
  e && Ct(e);
}).catch(() => {
}), !customElements.define.__jellyha_bar_patched) {
  const e = customElements, t = e.define.bind(e), i = e.get.bind(e), a = function(s, o, r) {
    if (s !== "ha-bar-media-player")
      return t(s, o, r);
    if (i(s)) {
      Ct(o);
      return;
    }
    t(s, o, r), Ct(o);
  };
  a.__jellyha_bar_patched = !0, customElements.define = a;
}
function ki() {
  document.querySelectorAll("ha-bar-media-player").forEach((t) => {
    t.entityId === "browser" && Be(t);
  });
}
typeof window < "u" && (window.addEventListener("location-changed", () => setTimeout(ki, 150)), window.addEventListener("popstate", () => setTimeout(ki, 150)));
//# sourceMappingURL=jellyha-cards.js.map
