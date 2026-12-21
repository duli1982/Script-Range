import { createFileRoute } from "@tanstack/react-router";
import { RangeApp } from "@/components/range-app";

export const Route = createFileRoute("/")({ component: RangeApp });
