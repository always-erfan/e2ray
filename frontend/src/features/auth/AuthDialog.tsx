import { useApp } from "@/context/AppContext";
import { AuthForm } from "./AuthForm";

export function AuthDialog() {
  const { status } = useApp();
  const challenge = status.authChallenge;

  if (!challenge) return null;
  return <AuthForm key={challenge.id} challenge={challenge} />;
}
