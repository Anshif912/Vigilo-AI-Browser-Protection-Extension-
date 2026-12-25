import { analysisService } from './services/analysisService';
import { getSettings, updateSettings } from './services/storage';
import { isSafeHttpUrl } from './services/urlSafety';

// Initialize default storage settings on extension install (never overwrite existing user data)
chrome.runtime.onInstalled.addListener(async (details) => {
  if (details.reason === 'install') {
    const current = await getSettings();
    await updateSettings(current);
  }
});

// Listen for tab navigation updates
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const url = changeInfo.url || tab.url;
  if (!url) return;

  // Delegate processing to thin AnalysisService
  analysisService.handleNavigation(tabId, url);
});

function isTrustedExtensionSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id !== chrome.runtime.id) return false;
  const extOrigin = chrome.runtime.getURL('');
  return typeof sender.url === 'string' && sender.url.startsWith(extOrigin);
}

// Listen for extension messages with strict sender & schema validation
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) {
    sendResponse({ status: 'rejected', reason: 'UNTRUSTED_SENDER' });
    return;
  }

  if (!message || typeof message !== 'object' || typeof message.action !== 'string') {
    sendResponse({ status: 'rejected', reason: 'MALFORMED_MESSAGE' });
    return;
  }

  if (message.action === 'ALLOW_BYPASS') {
    // Only trusted internal extension pages (blocked.html / warning.html) may approve bypasses
    if (!isTrustedExtensionSender(sender)) {
      sendResponse({ status: 'rejected', reason: 'FORBIDDEN_BYPASS_SOURCE' });
      return;
    }
    if (!isSafeHttpUrl(message.url)) {
      sendResponse({ status: 'rejected', reason: 'INVALID_BYPASS_URL' });
      return;
    }
    analysisService.allowBypass(message.url);
    sendResponse({ status: 'bypassed' });
    return;
  }

  if (message.action === 'DOM_INTERSTITIAL_DETECTED') {
    if (!sender.tab?.id || !isSafeHttpUrl(message.url)) {
      sendResponse({ status: 'rejected', reason: 'INVALID_INTERSTITIAL_PAYLOAD' });
      return;
    }
    const domTitle = typeof message.dom_title === 'string' ? message.dom_title.slice(0, 512) : '';
    const domText = typeof message.dom_text === 'string' ? message.dom_text.slice(0, 4000) : '';
    analysisService.handleDomInspection(sender.tab.id, message.url, domTitle, domText);
    sendResponse({ status: 'analyzed' });
    return;
  }

  sendResponse({ status: 'rejected', reason: 'UNKNOWN_ACTION' });
});
