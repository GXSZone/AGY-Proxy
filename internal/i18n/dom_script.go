package i18n

import (
	"encoding/json"
	"fmt"
	"strings"
)

// BuildDOMTranslatorScript 生成纯 UI 展示层实时 DOM 翻译 JS 脚本（严格物理隔离输入区/代码区/Markdown，且兼容 Node VM 极简沙盒）。
// 安全红线：仅读写叶子 TextNode.nodeValue，绝不触碰或拦截 fetch / XHR / WebSocket / 协议数据。
func BuildDOMTranslatorScript(customDict map[string]string) string {
	merged := MergeDict(customDict)
	dictBytes, err := json.Marshal(merged)
	if err != nil {
		dictBytes = []byte("{}")
	}

	return fmt.Sprintf(`(function () {
  'use strict';
  if (typeof document === 'undefined' || !document) {
    return false;
  }
  var root = document.body || document.documentElement;
  if (!root || typeof document.createTreeWalker !== 'function') {
    return false;
  }

  var DICT = %s;
  var TEXT_NODE = (typeof Node !== 'undefined' && Node.TEXT_NODE) ? Node.TEXT_NODE : 3;
  var ELEMENT_NODE = (typeof Node !== 'undefined' && Node.ELEMENT_NODE) ? Node.ELEMENT_NODE : 1;
  var SHOW_TEXT = (typeof NodeFilter !== 'undefined' && NodeFilter.SHOW_TEXT) ? NodeFilter.SHOW_TEXT : 4;
  var FILTER_ACCEPT = (typeof NodeFilter !== 'undefined' && NodeFilter.FILTER_ACCEPT) ? NodeFilter.FILTER_ACCEPT : 1;
  var FILTER_REJECT = (typeof NodeFilter !== 'undefined' && NodeFilter.FILTER_REJECT) ? NodeFilter.FILTER_REJECT : 2;

  var PROTECTED_TAGS = {
    INPUT: true,
    TEXTAREA: true,
    CODE: true,
    PRE: true,
    KBD: true,
    SAMP: true,
    SCRIPT: true,
    STYLE: true,
    NOSCRIPT: true,
    SVG: true,
    CANVAS: true
  };
  var PROTECTED_SELECTOR = 'INPUT, TEXTAREA, CODE, PRE, KBD, SAMP, SCRIPT, STYLE, NOSCRIPT, [contenteditable], [data-markdown-root], .monaco-editor';

  var g = (typeof globalThis !== 'undefined') ? globalThis : ((typeof window !== 'undefined') ? window : {});
  if (g.__agyI18nState && g.__agyI18nState.observer && typeof g.__agyI18nState.observer.disconnect === 'function') {
    try { g.__agyI18nState.observer.disconnect(); } catch (e) {}
  }

  var originals = (g.__agyI18nState && g.__agyI18nState.originals) ? g.__agyI18nState.originals : new Map();
  var lastTranslated = (g.__agyI18nState && g.__agyI18nState.lastTranslated) ? g.__agyI18nState.lastTranslated : new Map();

  function isElementProtected(el) {
    var cur = el;
    while (cur) {
      if (cur.nodeType === ELEMENT_NODE) {
        var tag = cur.tagName ? String(cur.tagName).toUpperCase() : '';
        if (PROTECTED_TAGS[tag]) {
          return true;
        }
        if (cur.isContentEditable === true) {
          return true;
        }
        if (typeof cur.hasAttribute === 'function') {
          if (cur.hasAttribute('data-markdown-root')) {
            return true;
          }
          if (cur.hasAttribute('contenteditable')) {
            var ceVal = typeof cur.getAttribute === 'function' ? cur.getAttribute('contenteditable') : 'true';
            if (ceVal === null || String(ceVal).toLowerCase() !== 'false') {
              return true;
            }
          }
        }
        var cls = '';
        if (typeof cur.getAttribute === 'function') {
          cls = cur.getAttribute('class') || '';
        } else if (cur.attributes && cur.attributes.class) {
          cls = cur.attributes.class;
        } else if (typeof cur.className === 'string') {
          cls = cur.className;
        }
        if (cls && (cls.indexOf('monaco-editor') !== -1 || cls.indexOf('markdown-body') !== -1)) {
          return true;
        }
        if (typeof cur.closest === 'function') {
          try {
            if (cur.closest(PROTECTED_SELECTOR)) {
              return true;
            }
          } catch (e) {}
        }
      }
      cur = cur.parentElement || cur.parentNode || null;
    }
    return false;
  }

  function isTextNodeProtected(node) {
    if (!node || node.nodeType !== TEXT_NODE) {
      return true;
    }
    var parent = node.parentElement || node.parentNode || null;
    if (!parent) {
      return true;
    }
    return isElementProtected(parent);
  }

  function translateTextNode(node) {
    if (isTextNodeProtected(node)) {
      return;
    }
    var raw = node.nodeValue;
    if (typeof raw !== 'string') {
      originals.delete(node);
      lastTranslated.delete(node);
      return;
    }
    if (lastTranslated.has(node)) {
      if (node.nodeValue !== lastTranslated.get(node)) {
        originals.delete(node);
        lastTranslated.delete(node);
      } else if (originals.has(node)) {
        raw = originals.get(node);
      }
    }
    if (!raw) {
      return;
    }
    var trimmed = raw.trim();
    if (!trimmed) {
      return;
    }
    var mapped = Object.prototype.hasOwnProperty.call(DICT, trimmed) ? DICT[trimmed] : null;
    if (!mapped || mapped === trimmed) {
      return;
    }
    if (!originals.has(node)) {
      originals.set(node, raw);
    }
    var leadLen = raw.indexOf(trimmed);
    var lead = leadLen > 0 ? raw.slice(0, leadLen) : '';
    var tail = raw.slice(leadLen + trimmed.length);
    var nextVal = lead + mapped + tail;
    lastTranslated.set(node, nextVal);
    if (node.nodeValue !== nextVal) {
      node.nodeValue = nextVal;
    }
  }

  function translateSubtree(startNode) {
    if (!startNode) {
      return;
    }
    if (startNode.nodeType === TEXT_NODE) {
      translateTextNode(startNode);
      return;
    }
    if (isElementProtected(startNode)) {
      return;
    }
    var walker = document.createTreeWalker(startNode, SHOW_TEXT, {
      acceptNode: function (n) {
        return isTextNodeProtected(n) ? FILTER_REJECT : FILTER_ACCEPT;
      }
    });
    var cur;
    while ((cur = walker.nextNode()) !== null) {
      translateTextNode(cur);
    }
  }

  // 立即同步执行首轮遍历，不依赖异步定时器
  translateSubtree(root);

  var observer = null;
  if (typeof MutationObserver !== 'undefined') {
    try {
      observer = new MutationObserver(function (mutations) {
        for (var i = 0; i < mutations.length; i++) {
          var m = mutations[i];
          if (m.type === 'characterData' && m.target) {
            translateTextNode(m.target);
          } else if (m.addedNodes) {
            for (var j = 0; j < m.addedNodes.length; j++) {
              translateSubtree(m.addedNodes[j]);
            }
          }
        }
      });
      observer.observe(root, { childList: true, subtree: true, characterData: true });
    } catch (e) {
      observer = null;
    }
  }

  g.__agyI18nState = {
    active: true,
    originals: originals,
    lastTranslated: lastTranslated,
    observer: observer
  };
  return true;
})();`, strings.TrimSpace(string(dictBytes)))
}

// BuildRevertScript 生成卸载监听并精确还原所有受改写 TextNode 原文的 JS 脚本。
func BuildRevertScript() string {
	return `(function () {
  'use strict';
  var g = (typeof globalThis !== 'undefined') ? globalThis : ((typeof window !== 'undefined') ? window : {});
  var state = g.__agyI18nState;
  if (!state) {
    return false;
  }
  if (state.observer && typeof state.observer.disconnect === 'function') {
    try {
      state.observer.disconnect();
    } catch (e) {}
  }
  if (state.originals && typeof state.originals.forEach === 'function') {
    state.originals.forEach(function (originalText, textNode) {
      if (textNode && typeof textNode.nodeValue === 'string' && typeof originalText === 'string') {
        if (state.lastTranslated && state.lastTranslated.has(textNode) && textNode.nodeValue !== state.lastTranslated.get(textNode)) {
          return;
        }
        textNode.nodeValue = originalText;
      }
    });
    if (typeof state.originals.clear === 'function') {
      state.originals.clear();
    }
  }
  if (state.lastTranslated && typeof state.lastTranslated.clear === 'function') {
    state.lastTranslated.clear();
  }
  state.active = false;
  g.__agyI18nState = null;
  return true;
})();`
}
