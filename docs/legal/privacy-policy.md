<!-- summary: The LocalGateKeys apps collect nothing from your vault; in-app Pro purchases send the store receipt to the licence server. What this website, update checks, the licence revocation list and Pro purchases involve. -->
<!-- draft-notice -->
> **DRAFT for legal review. Not legal advice. Do not publish as is.** This document was drafted without a lawyer. It must be reviewed and adapted by a lawyer qualified in {{JURISDICTION}} (and, where you sell to them, for the EU/UK GDPR and US state privacy laws) before it is published or relied on.
<!-- /draft-notice -->

# LocalGateKeys Privacy Policy


Effective date: {{PRIVACY_EFFECTIVE_DATE}}

This policy explains what personal data {{COMPANY_NAME}}, {{COMPANY_ADDRESS}} ("we", "us") processes in connection with the LocalGateKeys software, the website at {{DOMAIN}} and Pro purchases. We are the controller for the processing described here, except where we say another company is.

## 1. Summary

- **The apps collect nothing from your vault.** The LocalGateKeys apps, browser extension and local browser helper do not send us your vault, usage data, crash reports or analytics. There is no account. The only exception is a Pro purchase made in the App Store or Google Play: the app sends the store's purchase record to our licence server (section 7).
- **The website uses only cookieless Cloudflare Web Analytics** and its own download-button counter, as described in section 4. It sets no analytics cookies and loads no advertising trackers.
- **Payments are handled by {{MERCHANT_OF_RECORD}}**, our merchant of record. We never see your card details.
- **Our servers only see ordinary connection data** when you choose Check for updates in the Windows app (section 3), and once when the app claims a Pro licence for an App Store or Google Play purchase (section 7).

## 2. The apps

### 2.1 Your vault

Your vault, attachments, backups and settings are stored on your devices. They are encrypted with keys derived from your master password, which never leaves your device. We do not receive, store or have any way to access them.

### 2.2 No telemetry

The apps contain no telemetry, analytics, advertising identifiers or automatic crash reporting. Error logs are written only to your own device. If you choose to email us a log, we process what you send as described in section 6.

### 2.3 Browser extension

The extension communicates only with the LocalGateKeys app on the same computer, through a local helper program. It does not send page content, browsing history or logins to us or to anyone else.

The extension has access to all http and https websites, so that it can find sign-in forms. Save prompts are on by default. With them on, when you sign in on a website, the extension passes the username and password you entered to the LocalGateKeys app on your computer before you choose Save, so the app can offer to save them. The app keeps them in memory only, for at most 90 seconds, and deletes them sooner if you dismiss the prompt. It writes nothing until your vault is unlocked and you confirm the save in the app. Nothing is sent off your device. You can turn save prompts off for a website in the extension's menu. That stops this on that website, but it does not remove the extension's browser permission for it; you can change that in your browser's extension settings. The Chrome Web Store, Microsoft Edge Add-ons and Firefox Add-ons may process data about installations under their own privacy policies.

### 2.4 Sync (Pro)

- **Over your home network**, your devices connect to each other directly. The data they exchange is encrypted end to end and does not pass through us.
- **Through your own cloud folder**, the app writes encrypted files to a folder on your device, and your cloud-drive provider (for example Microsoft OneDrive, Dropbox, Google Drive or Proton Drive) uploads them. Your provider can see that the files exist, their size and when they change, but not their contents. Your agreement with that provider governs its processing. We do not receive these files.

### 2.5 Requests to other websites, only if you turn them on

Two optional features make the apps contact services other than ours. Both are off by default, and strict offline mode blocks both.

- **Website icons.** With "Show website icons" turned on, the app downloads each saved website's icon from that website's own address. No username, password or vault data is sent, but each download tells that website, and anyone who can watch your network, that your vault has an account there. The website sees your IP address and the time, under its own privacy policy.
- **Breach checks.** When you start a breach check, the app sends the first five characters of each password's SHA-1 hash to Have I Been Pwned. The service sees your IP address, never the password, the full hash, the username or the website.

We do not receive any of this data.

## 3. Network requests the app makes to us

The Windows app contacts our update service at {{UPDATE_HOST}} only when you choose Check for updates. The Microsoft Store app then downloads only the licence revocation list (section 3.2), and only while strict offline mode is off. The retired installer builds (up to version 0.4.11) also download the update description (section 3.1); with strict offline mode on, they ask you first.

### 3.1 Update checks

When you choose Check for updates (or accept the app's offer to check after a long time offline), the app downloads one small signed file describing the latest version. The request contains:

- your IP address, as for any internet connection;
- the time of the request;
- the address of the file requested;
- the app's user agent, in the form `LocalGateKeys/<version>`, which tells us the version you use.

It contains no account, licence, device or vault identifier, and no cookie. The app does not download or install anything else unless you choose to, in your browser.

### 3.2 Licence revocation list

With each update check, the app downloads a signed list of revoked licences and checks your licence against it on your device. The request contains the same connection data as an update check and nothing about your licence. We therefore cannot tell from it which licence, or which customer, made the request.

### 3.3 Who processes this data and for how long

The update service is hosted by Cloudflare, Inc. as our processor. Cloudflare processes connection data to deliver the files and protect the service from abuse, under its data processing addendum. We do not keep our own logs of these requests, and we do not combine them with order data. Cloudflare's own retention of security logs is described in its privacy policy.

Legal basis (where the GDPR applies): our legitimate interest in delivering updates and the revocation list securely (Article 6(1)(f) GDPR), and performing our contract with Pro customers (Article 6(1)(b)).

## 4. This website

The website is a set of static pages hosted on Cloudflare Pages. To count page visits it uses Cloudflare Web Analytics, a small Cloudflare script that reports the page address, referrer, browser type, approximate country and page load timing. It sets no cookies, uses no browser storage and does not track you across sites, and we see only aggregate counts. The site also counts clicks on its download buttons itself: for each click it stores only the time, which store button was clicked, the button text, the page and the visitor's country (as reported by Cloudflare), with no IP address or cookie, and deletes each record after 13 months. If you reached the site by clicking one of our Google Ads ads, the page address contains a click code that Google adds (gclid); when you then click a download button we also store that code and send it to Google Ads, so Google can count that the ad led to a store visit. We send only that code and the time of the click, by uploading them to Google Ads as offline conversions. The site reads the code from the page address only; it does not store it in your browser. We erase the code from our records after 90 days, and Google processes it under its own privacy policy. The site sets no analytics cookies and loads no advertising scripts. Where applicable, our legal basis is our legitimate interests in understanding site use and improving the website (Article 6(1)(f) GDPR); you may object as described in section 10, or block the script with a content blocker. Cloudflare also processes your IP address and request details to deliver the pages and protect the site; we do not receive or keep these logs.

The one exception is the checkout page (`/buy`). It loads {{MERCHANT_OF_RECORD}}'s checkout script and payment form from {{MERCHANT_OF_RECORD}}'s servers, so that you can pay. {{MERCHANT_OF_RECORD}} processes what you enter there, and may use cookies or similar technology needed for the payment and to prevent fraud, under its own privacy policy: {{MERCHANT_PRIVACY_URL}}. The page also creates a random code in your browser that links your payment to your licence page (section 5.4). It is kept only in that browser tab and sent only to {{MERCHANT_OF_RECORD}} and our licence service.

When you visit, Cloudflare, Inc. processes your IP address, browser user agent, the pages you request and the time, as our processor, in order to deliver the pages and protect the site against attacks. We do not use this data to identify or profile visitors. Legal basis: legitimate interests (Article 6(1)(f) GDPR).

Links to the Microsoft Store, Chrome Web Store, Edge Add-ons, App Store and {{MERCHANT_OF_RECORD}} take you to other companies' websites, which have their own privacy policies.

## 5. Purchases

### 5.1 The merchant of record

Pro is sold by {{MERCHANT_OF_RECORD}}, which acts as the reseller and merchant of record. {{MERCHANT_OF_RECORD}} collects your payment details, billing information and tax information, processes the payment, calculates and remits tax and issues receipts and invoices. It is the controller of that data under its own privacy policy: {{MERCHANT_PRIVACY_URL}}. We never receive your full card or bank details.

### 5.2 What we receive

To issue and support your licence, {{MERCHANT_OF_RECORD}} gives us:

- your name and email address;
- your country (and postcode, where required for tax);
- your order number, product, price, tax, currency and date;
- your VAT ID, if you entered one;
- refund and chargeback status.

We use this data to generate and send your Licence File, resend it if you lose it, answer your questions, process refunds and revocations, prevent fraud and keep the records required by tax and accounting law.

Legal bases: performance of a contract (Article 6(1)(b) GDPR), legal obligations (Article 6(1)(c)) and legitimate interests in preventing fraud (Article 6(1)(f)).

### 5.3 The Licence File

Your licence contains a random licence ID, the edition, your name, your email address and the date it was issued, signed by us. Your name and email are included so that a licence can be traced to its buyer if it is shared. The licence is stored on your devices (also inside your encrypted vault) and checked there. The app never sends it to us.

### 5.4 Issuing and retrieving your licence

After payment, {{MERCHANT_OF_RECORD}} notifies our licence service, which runs on Cloudflare Workers. The service asks {{MERCHANT_OF_RECORD}} for your name and email address, creates your licence, and stores it in Cloudflare's key-value storage under a random link that only your browser knows, so the page you are sent to after checkout can show it. We keep issued licences there for as long as the licence is valid, so we can show or resend them. If a licence is revoked after a refund or chargeback, its record, including your name and email address, is deleted automatically 30 days later; the delay lets us restore the licence if the refund is reversed. We also keep an index from your order number to the licence so the same order is never issued twice. A separate record in Cloudflare's D1 database links that random link to your order number and licence ID, so one link can only ever show one order's licence; it holds no name, email or payment details and is kept as long as the licence.

The licence service keeps short error logs at Cloudflare to help us fix problems. They may contain an order number or licence ID, never card details, and Cloudflare deletes them after at most 7 days.

### 5.5 Retention

We keep order records for {{ORDER_RETENTION}}, as required by tax and accounting law, and then delete them. Revoked licence IDs stay on the revocation list for as long as the licence could otherwise be used; the list contains licence IDs only, not names or email addresses.

## 6. Support emails

If you email us, we process your email address, your message and anything you attach, in order to answer you. The email is processed by our email provider as our processor. We keep support emails for {{SUPPORT_RETENTION}} after the conversation ends. Please never send your master password, recovery phrase, vault file or unencrypted backups.

Legal basis: legitimate interests in answering your request (Article 6(1)(f) GDPR), or performance of a contract if you are a customer (Article 6(1)(b)).

## 7. iPhone app

7.1 The LocalGateKeys iPhone and Mac apps send us nothing from your vault. They sync only with your own devices, over your own network, or through your own cloud folder. When you buy Pro in the app, the app sends the App Store's signed purchase record to our licence server, which checks it with Apple and returns a licence that also unlocks your other devices (see 7.3). The App Store privacy label therefore lists "Purchases: Purchase History", used only for app functionality, not linked to you and not used for tracking.

7.2 Apple processes data about your App Store download and purchases under Apple's privacy policy. We receive only aggregated, non-identifying download and sales reports from Apple.

7.3 The purchase record contains the product, the App Store's transaction identifiers, dates, the store country, the price and currency, and a device verification value that Apple generates for the purchase; it has no name, email or Apple Account details. The app sends it once, the next time you unlock after buying, even with strict offline mode on, because the licence it returns is what unlocks Pro on your other devices. We keep the original transaction identifier and the licence issued for it for as long as the licence can be used, so a reinstall gets the same licence and a refund can revoke it. The Android app does the same with the Google Play purchase token and product ID, identifying itself only as `LocalGateKeys/<version>` (Play Data safety: "Purchase history", app functionality). To limit abuse, the licence server keeps a keyed hash of your IP address for up to one hour.

7.4 If you choose to share analytics with app developers in your iPhone settings, Apple may provide us with crash reports that do not identify you. We use them only to fix bugs.

7.5 If you use the LocalGateKeys Wear OS tile, the Android app sends the titles and current codes of the two-factor codes you pinned, never their secrets, to your paired watch through Google Play services' Wearable Data Layer, directly over Bluetooth or Wi-Fi while the watch is nearby. Nothing of this reaches us. Google Play services provides this connection under Google's privacy policy and, like any app that uses it, may send Google its own diagnostic data about the service. Without a paired watch running the tile, nothing is sent.

## 8. Sharing

We do not sell or rent personal data, and apart from the ad click code described in section 4 we do not share it for advertising. We share it only with:

- {{MERCHANT_OF_RECORD}}, for orders and refunds;
- Cloudflare, Inc., which hosts the website, the update service and the licence service;
- our email provider, for support;
- Google (Google Ireland Limited, and Google LLC), only the Google Ads click code (gclid) and the time of the click from a visit that came from one of our ads, so Google Ads can count ad conversions (section 4);
- ntfy.sh, a push-notification service that tells us about each sale and refund. The notification contains the price, currency and store country, never your name, email address or order number;
- professional advisers and authorities, where required by law.

## 9. International transfers

Cloudflare, {{MERCHANT_OF_RECORD}}, Google, ntfy.sh and our email provider may process data outside your country, including in the United States. Where the GDPR applies, these transfers are protected by an adequacy decision (such as the EU-US Data Privacy Framework, where the recipient is certified) or by the European Commission's standard contractual clauses.

## 10. Your rights

Depending on where you live, you may have the right to access, correct, delete, restrict or object to the processing of your personal data, to data portability, and to withdraw consent. To exercise these rights, email {{PRIVACY_EMAIL}}. We may ask you to confirm you control the email address on an order.

Because the apps do not send us your vault or usage data, we hold no such data to give you, correct or delete. Your vault is under your control on your devices.

You have the right to complain to a data protection supervisory authority, in particular in the country where you live or work. Our lead authority is the President of the Personal Data Protection Office in Poland (Prezes Urzędu Ochrony Danych Osobowych, uodo.gov.pl).

## 11. Children

LocalGateKeys is not directed at children under 16, and we do not knowingly sell to them.

## 12. Security

We protect the data we hold (order records and support email) with access control and two-factor authentication on the accounts that store it. Licence files and update manifests are signed with keys that are not stored on the servers that publish them.

## 13. Changes

We will post any changes to this policy on this page and update the effective date. If a change affects what the apps send, we will also describe it in the release notes before that version is released.

## 14. Contact

{{COMPANY_NAME}}, {{COMPANY_ADDRESS}}. Privacy questions: {{PRIVACY_EMAIL}}.
