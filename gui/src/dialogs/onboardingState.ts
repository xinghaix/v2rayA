export function shouldShowOnboarding(): boolean {
  return localStorage.getItem("onboardingSeen") === null;
}
