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
  /** Data request (§ 4.6): the app did not declare the requested set of
   *  fields or declared another one. Current app builds show their own
   *  text for this refusal; this one is read by a build from before
   *  `fields`, so it asks to update. */
  fieldsMismatch: string;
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
    fieldsMismatch: 'Обновите Secret Keeper: эта версия приложения не может передать данные этому сайту.',
    from: 'Откуда',
    ip: 'IP-адрес',
    browser: 'Браузер',
    unknownBrowser: 'неизвестный браузер',
  },
  en: {
    accessDenied: 'Sign-in confirmed, but access is not open yet. If you are expected here, your next sign-in will go through.',
    kindMismatch: 'The site asked for a different kind of data. Refresh the QR code and try again.',
    fieldsMismatch: 'Update Secret Keeper: this version of the app cannot send data to this site.',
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
