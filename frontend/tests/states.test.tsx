import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { AwaitingBackend, ServiceDown } from "../src/design-system";

describe("state components", () => {
  it("AwaitingBackend names its port and SRS features", () => {
    render(<AwaitingBackend port="grc.posture" srs={["M10-03"]} title="Inherent vs residual risk" />);
    expect(screen.getByText(/awaiting backend integration/i)).toBeInTheDocument();
    expect(screen.getByText(/port grc\.posture · M10-03/)).toBeInTheDocument();
  });
  it("ServiceDown shows the URL that did not answer", () => {
    render(<ServiceDown service="Blue" url="http://127.0.0.1:8010" />);
    expect(screen.getByRole("alert")).toHaveTextContent("http://127.0.0.1:8010");
  });
});
