import { memo } from "react";
import { deviceSvg } from "../../packet/device-art";
import type { DeviceKind } from "../../packet/types";

export const DeviceArt = memo(function DeviceArt({ kind, accent }: { kind: DeviceKind; accent: string }) {
  return <span className="ps-art" dangerouslySetInnerHTML={{ __html: deviceSvg(kind, accent) }} />;
});
