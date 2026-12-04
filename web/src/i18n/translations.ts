import { en } from './en';
import { fa } from './fa';

export type Lang = 'fa' | 'en';

export const translations = {
  fa,
  en,
} as const;
