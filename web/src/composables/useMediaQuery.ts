import { onScopeDispose, shallowRef, type Ref } from 'vue';

export function useMediaQuery(media: string): Readonly<Ref<boolean>> {
    const query = typeof window.matchMedia === 'function' ? window.matchMedia(media) : null;
    const matches = shallowRef(query?.matches ?? false);
    const onChange = (e: MediaQueryListEvent) => (matches.value = e.matches);
    query?.addEventListener?.('change', onChange);
    onScopeDispose(() => query?.removeEventListener?.('change', onChange));
    return matches;
}
