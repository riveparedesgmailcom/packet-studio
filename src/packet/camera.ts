export interface Pan {
  x: number;
  y: number;
}

export function focusShift(device: { x: number; y: number } | undefined): Pan {
  if (!device) return { x: 0, y: 0 };
  return { x: (50 - device.x) * 3.4, y: (50 - device.y) * 2.4 };
}

/** Follow adds the stage shift. Manual control uses only the saved pan. */
export function frameOffset(pan: Pan, shift: Pan, follow: boolean): Pan {
  if (!follow) return { x: pan.x, y: pan.y };
  return { x: pan.x + shift.x, y: pan.y + shift.y };
}

/** Fold the current follow shift into pan so grabbing the canvas does not jump. */
export function takeManualControl(pan: Pan, shift: Pan, follow: boolean): { pan: Pan; follow: false } {
  return { pan: frameOffset(pan, shift, follow), follow: false };
}

export function resetCamera(): { pan: Pan; scale: number; follow: true } {
  return { pan: { x: 0, y: 0 }, scale: 1, follow: true };
}
