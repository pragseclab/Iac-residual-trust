declare module 'tldjs' {
    export function getDomain(url: string): string | null;
    export function getSubdomain(url: string): string | null;
    export function getPublicSuffix(url: string): string | null;
}
