// Deterministic map geometry in SVG viewBox units.
//   orbit: controller in the middle, APs on an ellipse, clients orbiting them
//   strip: a short banner for list pages
//   focus: one AP with its clients named
//   stack: narrow screens
// orbit and strip fall back to a grid when a ring or row would crowd.
import { normMac } from './devices';
import type { MapAp, MapClient } from './network';

export type MapVariant = 'orbit' | 'strip' | 'focus' | 'stack';

export interface PlacedClient {
    client: MapClient;
    x: number;
    y: number;
    anchor: 'start' | 'end' | 'middle';
    labelX: number;
    labelY: number;
}

export interface PlacedAp {
    ap: MapAp;
    x: number;
    y: number;
    labelY: number;
    link: string;
    clients: PlacedClient[];
    hidden: number;
}

export interface MapLayout {
    width: number;
    height: number;
    /** Rows instead of a ring or banner: it grows downwards with the APs. */
    grid?: boolean;
    /** captionBeside keeps the caption clear of links that leave downwards. */
    controller: { x: number; y: number; captionBeside?: boolean };
    nodes: PlacedAp[];
}

function curve(ax: number, ay: number, bx: number, by: number): string {
    const mx = (ax + bx) / 2;
    const my = (ay + by) / 2;
    // A gentle bow, so links read as connections rather than a wheel of spokes.
    return `M${ax} ${ay} Q${mx + (by - ay) * 0.08} ${my - (bx - ax) * 0.08} ${bx} ${by}`;
}

const r1 = (n: number) => Math.round(n * 10) / 10;

// The first `cap` clients. A selected one that does not fit takes the last
// place; the others never move.
function pick(all: MapClient[], cap: number, selected: string): MapClient[] {
    const shown = all.slice(0, cap);
    const wanted = all.find((c) => normMac(c.mac) === selected);
    if (wanted && cap > 0 && !shown.includes(wanted)) shown[shown.length - 1] = wanted;
    return shown;
}

// One AP is the common home setup: it gets the room, and every client a name.
function single(ap: MapAp, picked: string): MapLayout {
    const width = 1000;
    const height = 620;
    const controller = { x: 130, y: 310 };
    const x = 600;
    const y = 310;
    const shown = pick(ap.clients, 18, picked);
    const clients = shown.map((client, j): PlacedClient => {
        // Spread over 280 degrees, leaving the side of the controller link free.
        const step = 280 / Math.max(shown.length, 1);
        const a = ((-140 + step * (j + 0.5)) * Math.PI) / 180;
        const radius = shown.length > 10 && j % 2 ? 250 : 190;
        const cx = r1(x + Math.cos(a) * radius * 1.1);
        const cy = r1(y + Math.sin(a) * radius);
        const anchor = Math.cos(a) >= 0 ? 'start' : 'end';
        return { client, x: cx, y: cy, anchor, labelX: cx + (anchor === 'start' ? 12 : -12), labelY: cy + 4 };
    });
    return {
        width,
        height,
        controller,
        nodes: [
            {
                ap,
                x,
                y,
                labelY: y + 56,
                link: `M${controller.x} ${controller.y} L${x} ${y}`,
                clients,
                hidden: ap.clients.length - shown.length,
            },
        ],
    };
}

// Any number of APs: rows that grow downwards instead of a crowding ring.
function grid(aps: MapAp[], selected: string, picked: string): MapLayout {
    const width = 1000;
    const columns = 6;
    const slot = width / columns;
    const controller = { x: 500, y: 48, captionBeside: true };
    let top = 138;
    const nodes: PlacedAp[] = [];
    for (let start = 0; start < aps.length; start += columns) {
        const row = aps.slice(start, start + columns);
        const expanded = row.some((ap) => normMac(ap.mac) === selected && ap.clients.length > 0);
        row.forEach((ap, i) => {
            const x = r1(slot * (i + 0.5));
            const y = top;
            const shown = normMac(ap.mac) === selected ? pick(ap.clients, 16, picked) : [];
            const clients = shown.map((client, j): PlacedClient => {
                const cx = r1(x + ((j % 4) - 1.5) * 20);
                const cy = y + 92 + Math.floor(j / 4) * 20;
                return { client, x: cx, y: cy, anchor: 'middle', labelX: cx, labelY: cy - 10 };
            });
            nodes.push({
                ap,
                x,
                y,
                labelY: y + 50,
                // A bus: down the middle gutter, across above the row, into the AP.
                link: `M${controller.x} ${controller.y} V${y - 58} H${x} V${y}`,
                clients,
                hidden: ap.clients.length - shown.length,
            });
        });
        top += expanded ? 220 : 140;
    }
    return { width, height: top - 40, grid: true, controller, nodes };
}

const LABEL_HALF = 88;
const DOT_GAP = 16;

function orbit(aps: MapAp[], selected: string, picked: string): MapLayout {
    if (aps.length === 1) return single(aps[0], picked);
    if (aps.length > 10) return grid(aps, selected, picked);
    const width = 1000;
    const height = 620;
    const controller = { x: 500, y: 310 };
    const n = aps.length;
    const crowded = n > 6;
    const start = n === 2 ? 180 : -90;
    const dots: { x: number; y: number }[] = [];
    const nodes = aps.map((ap, i): PlacedAp => {
        const angle = ((start + (i * 360) / Math.max(n, 1)) * Math.PI) / 180;
        const x = r1(controller.x + Math.cos(angle) * (crowded ? 390 : 300));
        const y = r1(controller.y + Math.sin(angle) * (crowded ? 240 : 185));
        // A crowded ring shows counts; the selected AP still fans its clients out.
        const shown = !crowded
            ? pick(ap.clients, 14, picked)
            : normMac(ap.mac) === selected
              ? pick(ap.clients, 8, picked)
              : [];
        const clients = shown.map((client, j): PlacedClient => {
            const ring = j < 8 ? 0 : 1;
            const inRing = ring === 0 ? Math.min(shown.length, 8) : shown.length - 8;
            const k = ring === 0 ? j : j - 8;
            const a = angle + (((k - (inRing - 1) / 2) * 32 + ring * 16) * Math.PI) / 180;
            const radius = (crowded ? 56 : 76) + ring * 26;
            let cx = r1(x + Math.cos(a) * radius);
            const cy = r1(y + Math.sin(a) * radius);
            // The AP's name and status sit under it (over it, below the controller):
            // a dot that would land on them moves out to the side.
            const dy = cy - y;
            const onLabels =
                (y <= controller.y ? dy > 34 && dy < 90 : dy < -36 && dy > -90) && Math.abs(cx - x) < LABEL_HALF;
            if (onLabels) cx = r1(x + (cx < x ? -LABEL_HALF : LABEL_HALF));
            // Further out again while another dot already has the spot.
            // At the edge of the canvas it turns back inwards.
            let step = cx < x ? -DOT_GAP : DOT_GAP;
            while (dots.some((d) => Math.hypot(d.x - cx, d.y - cy) < DOT_GAP)) {
                if (cx + step < DOT_GAP / 2 || cx + step > width - DOT_GAP / 2) step = -step;
                cx = r1(cx + step);
            }
            dots.push({ x: cx, y: cy });
            const side = (cx - x) / radius;
            const anchor = side > 0.05 ? 'start' : side < -0.05 ? 'end' : 'middle';
            return {
                client,
                x: cx,
                y: cy,
                anchor,
                labelX: anchor === 'start' ? cx + 12 : anchor === 'end' ? cx - 12 : cx,
                labelY: anchor === 'middle' ? (Math.sin(a) < 0 ? cy - 12 : cy + 20) : cy + 4,
            };
        });
        return {
            ap,
            x,
            y,
            labelY: y <= controller.y ? y + 56 : y - 68,
            link: curve(controller.x, controller.y, x, y),
            clients,
            hidden: ap.clients.length - shown.length,
        };
    });
    return { width, height, controller, nodes };
}

function strip(aps: MapAp[], selected: string, picked: string): MapLayout {
    if (aps.length > 7) return grid(aps, selected, picked);
    const width = 1000;
    const height = 266;
    const controller = { x: 500, y: 46, captionBeside: true };
    const slot = width / Math.max(aps.length, 1);
    const perRow = Math.max(1, Math.min(8, Math.floor((slot - 16) / 16)));
    const nodes = aps.map((ap, i): PlacedAp => {
        const x = r1(slot * (i + 0.5));
        const y = 130;
        const shown = pick(ap.clients, perRow * 3, picked);
        const clients = shown.map((client, j): PlacedClient => {
            const row = Math.floor(j / perRow);
            const inRow = Math.min(perRow, shown.length - row * perRow);
            const cx = r1(x + (j - row * perRow - (inRow - 1) / 2) * 16);
            const cy = 214 + row * 16;
            return { client, x: cx, y: cy, anchor: 'middle', labelX: cx, labelY: 260 };
        });
        return {
            ap,
            x,
            y,
            labelY: y + 48,
            link: `M${controller.x} ${controller.y} C${controller.x} 92 ${x} 72 ${x} ${y}`,
            clients,
            hidden: ap.clients.length - shown.length,
        };
    });
    return { width, height, controller, nodes };
}

function focus(ap: MapAp | undefined, selectedClient: string): MapLayout {
    const width = 520;
    const height = 280;
    const controller = { x: 52, y: 140 };
    if (!ap) return { width, height, controller, nodes: [] };
    const x = 200;
    const y = 140;
    const shown = pick(ap.clients, 7, selectedClient);
    const clients = shown.map((client, j): PlacedClient => {
        const cy = r1(y + (j - (shown.length - 1) / 2) * 34);
        const cx = r1(340 - Math.abs(j - (shown.length - 1) / 2) * 7);
        return { client, x: cx, y: cy, anchor: 'start', labelX: cx + 12, labelY: cy + 4 };
    });
    return {
        width,
        height,
        controller,
        nodes: [
            {
                ap,
                x,
                y,
                labelY: y + 50,
                link: `M${controller.x} ${controller.y} L${x} ${y}`,
                clients,
                hidden: ap.clients.length - shown.length,
            },
        ],
    };
}

function stack(aps: MapAp[], picked: string): MapLayout {
    const width = 390;
    const controller = { x: 195, y: 40 };
    let top = 110;
    const nodes = aps.map((ap): PlacedAp => {
        const shown = pick(ap.clients, 5, picked);
        const rows = Math.max(shown.length, 1);
        const block = Math.max(112, rows * 26 + 24);
        const x = 86;
        const y = top + 34;
        const clients = shown.map((client, j): PlacedClient => {
            const cy = y + (j - (shown.length - 1) / 2) * 26;
            return { client, x: 196, y: cy, anchor: 'start', labelX: 208, labelY: cy + 4 };
        });
        top += block;
        return {
            ap,
            x,
            y,
            labelY: y + 46,
            link: `M${controller.x} ${controller.y} L24 ${controller.y} L24 ${y} L${x} ${y}`,
            clients,
            hidden: ap.clients.length - shown.length,
        };
    });
    return { width, height: top + 10, controller, nodes };
}

export function layoutMap(aps: MapAp[], variant: MapVariant, focusAp = '', selectedClient = ''): MapLayout {
    const picked = normMac(selectedClient);
    if (variant === 'focus')
        return focus(
            aps.find((a) => normMac(a.mac) === normMac(focusAp)),
            picked,
        );
    if (variant === 'strip') return strip(aps, normMac(focusAp), picked);
    if (variant === 'stack') return stack(aps, picked);
    return orbit(aps, normMac(focusAp), picked);
}
