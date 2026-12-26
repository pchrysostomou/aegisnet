import { redirect } from "next/navigation";

/** The incident queue is where an analyst starts. */
export default function HomePage() {
  redirect("/incidents");
}
