// What clicking something on a map does, the same on every screen.
import { useConsoleStore } from '../useConsole';

export function useMapActions() {
    const c = useConsoleStore();
    function openAp(mac: string, candidate: boolean): void {
        if (candidate) c.go('adopt');
        else c.openDevice(mac);
    }
    function openClient(mac: string): void {
        c.closePanel();
        c.go('clients');
        if (c.selectedClient !== mac) c.selectClient(mac);
    }
    return { openAp, openClient };
}
