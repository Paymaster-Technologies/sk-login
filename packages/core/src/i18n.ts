// Texts the server shows to a person: the access refusal (shown by the
// Secret Keeper app on behalf of the service and by the browser popup) and
// the request context lines. Two languages, as in the app; the service can
// replace any text via `messages` in the SkLogin options.

export type Lang = 'ru' | 'en';

export interface Messages {
  /** The address is proven but there is no access. One text for all
   *  reasons: we do not tell the user who is on the list and who is blocked. */
  accessDenied: string;
  /** Data request (§ 4.6): the app sent a record of another kind than the
   *  QR asked for, or values that are not a record. */
  kindMismatch: string;
  /** Saving to the vault (§ 4.8): the request is bound to another address
   *  than the one that scanned the code. The app shows it under its own
   *  title. */
  saveOtherProfile: string;
  /** Saving to the vault (§ 4.8): the person pressed "Decline" on the
   *  page. The app has its own text for this refusal. */
  saveDeclined: string;
  /** Signing a document (§ 4.9): the request is bound to another address
   *  than the one that scanned the code. */
  signOtherProfile: string;
  /** Signing a document (§ 4.9): the app's reply held no signature that
   *  stands over the document. The app shows this text as the reason. */
  signRejected: string;
  /** Signing a document (§ 4.9): the page closed the request while the
   *  document was open in the app. The app has its own text for this
   *  refusal. */
  signDeclined: string;
  /** Request context (challenge v2). */
  from: string;
  ip: string;
  browser: string;
  unknownBrowser: string;
}

export const defaultMessages: Record<Lang, Messages> = {
  ru: {
    accessDenied: 'Вход подтверждён, доступ пока не открыт. Если вас здесь ждут, следующий вход пройдёт.',
    kindMismatch: 'Сайт запрашивал другой тип данных. Обновите QR-код и попробуйте ещё раз.',
    saveOtherProfile: 'Эти данные сайт отдаёт другому профилю Secret Keeper: тому, с которым выполнен вход на сайте.',
    saveDeclined: 'Передачу отклонили на странице сайта.',
    signOtherProfile: 'Этот документ сайт даёт на подпись другому профилю Secret Keeper: тому, с которым выполнен вход на сайте.',
    signRejected: 'Подпись не прошла проверку. Документ не подписан.',
    signDeclined: 'Запрос на подпись закрыли на странице сайта. Документ не подписан.',
    from: 'Откуда',
    ip: 'IP-адрес',
    browser: 'Браузер',
    unknownBrowser: 'неизвестный браузер',
  },
  en: {
    accessDenied: 'Sign-in confirmed, but access is not open yet. If you are expected here, your next sign-in will go through.',
    kindMismatch: 'The site asked for a different kind of data. Refresh the QR code and try again.',
    saveOtherProfile: 'The site hands this data to another Secret Keeper profile: the one signed in on the site.',
    saveDeclined: 'The transfer was declined on the page of the site.',
    signOtherProfile: 'The site gives this document to another Secret Keeper profile to sign: the one signed in on the site.',
    signRejected: 'The signature did not pass the check. The document is not signed.',
    signDeclined: 'The signing request was closed on the page of the site. The document is not signed.',
    from: 'Location',
    ip: 'IP address',
    browser: 'Browser',
    unknownBrowser: 'unknown browser',
  },
};

/** Response language from Accept-Language: the first tag, ru* means ru, otherwise en. */
export function langFromAcceptLanguage(header: string | null | undefined): Lang {
  const first = (header ?? '').split(',')[0].trim().toLowerCase();
  return first === 'ru' || first.startsWith('ru-') ? 'ru' : 'en';
}

/** Dictionary with the service's overrides on top of the default texts. */
export function mergeMessages(overrides?: Partial<Record<Lang, Partial<Messages>>>): Record<Lang, Messages> {
  return {
    ru: { ...defaultMessages.ru, ...overrides?.ru },
    en: { ...defaultMessages.en, ...overrides?.en },
  };
}
