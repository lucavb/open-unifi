// Helpers shared by the console composables.
import { is401 } from '../api';

export function devicePath(mac: string): string {
    return '/api/v1/devices/' + encodeURIComponent(mac);
}
export function deviceWirelessPath(mac: string): string {
    return devicePath(mac) + '/wireless';
}
export function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
}
/** 401s belong to the token gate, not to a section's error line. */
export function sectionError(e: unknown, prefix: string): string {
    return is401(e) ? '' : prefix + message(e);
}
